// Windows: árbol de procesos (NtQuerySystemInformation), servicios (SCM) y firma Authenticode (WinVerifyTrust).
// Nada de esto requiere administrador ni usa la red.
#include "core/collector.h"
#include "core/common.h"
#include "core/procinfo.h"

#include <windows.h>
#include <bcrypt.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mscat.h>
#include <psapi.h>
#include <sddl.h>
#include <userenv.h>

#include <cstdio>
#include <filesystem>
#include <memory>

namespace {

std::string narrow(const wchar_t* w, int len = -1) {
    if (!w || len == 0) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w, len, nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(size_t(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, len, s.data(), n, nullptr, nullptr);
    if (len < 0) s.pop_back();  // terminador
    return s;
}

// Principio de SYSTEM_PROCESS_INFORMATION. A diferencia de Toolhelp32 incluye la hora de creación de todos
// los procesos sin tener que abrirlos (los protegidos no se dejan).
struct SysProcess {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER Reserved[3];
    LARGE_INTEGER CreateTime, UserTime, KernelTime;
    struct { USHORT Length, MaximumLength; PWSTR Buffer; } ImageName;
    LONG BasePriority;
    HANDLE ProcessId, ParentProcessId;
};

// Nombre del firmante a partir del estado de una verificación (hay que llamarla antes de cerrarlo).
std::string signerName(HANDLE state) {
    CRYPT_PROVIDER_DATA* prov = WTHelperProvDataFromStateData(state);
    CRYPT_PROVIDER_SGNR* sgnr = prov ? WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0) : nullptr;
    CRYPT_PROVIDER_CERT* cert = sgnr ? WTHelperGetProvCertFromChain(sgnr, 0) : nullptr;
    if (!cert || !cert->pCert) return {};
    wchar_t name[256] = {0};
    CertGetNameStringW(cert->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, 256);
    return narrow(name);
}

LONG verify(WINTRUST_DATA& wd, std::string& publisher) {
    wd.cbStruct = sizeof wd;
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    // Sin descargas: ni listas de revocación ni certificados intermedios.
    wd.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const HWND noUi = static_cast<HWND>(INVALID_HANDLE_VALUE);
    const LONG r = WinVerifyTrust(noUi, &action, &wd);
    publisher = signerName(wd.hWVTStateData);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(noUi, &action, &wd);
    return r;
}

// Firma por catálogo: así van firmados casi todos los ejecutables de Windows (svchost.exe...), cuyo
// archivo no lleva la firma dentro. false si ningún catálogo contiene el archivo.
bool verifyCatalog(const wchar_t* algorithm, HANDLE file, const std::wstring& path, LONG& result,
                   std::string& publisher) {
    HCATADMIN admin = nullptr;
    if (!CryptCATAdminAcquireContext2(&admin, nullptr, algorithm, nullptr, 0)) return false;
    bool found = false;
    BYTE hash[64];
    DWORD size = sizeof hash;
    if (CryptCATAdminCalcHashFromFileHandle2(admin, file, &size, hash, 0)) {
        if (HCATINFO cat = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, nullptr)) {
            CATALOG_INFO info{};
            info.cbStruct = sizeof info;
            if (CryptCATCatalogInfoFromContext(cat, &info, 0)) {
                std::wstring tag;  // el miembro del catálogo se busca por el hash en hexadecimal
                for (DWORD i = 0; i < size; ++i) {
                    wchar_t hex[3];
                    swprintf_s(hex, L"%02X", hash[i]);
                    tag += hex;
                }
                WINTRUST_CATALOG_INFO ci{};
                ci.cbStruct = sizeof ci;
                ci.pcwszCatalogFilePath = info.wszCatalogFile;
                ci.pcwszMemberTag = tag.c_str();
                ci.pcwszMemberFilePath = path.c_str();
                ci.hMemberFile = file;
                ci.pbCalculatedFileHash = hash;
                ci.cbCalculatedFileHash = size;
                ci.hCatAdmin = admin;
                WINTRUST_DATA wd{};
                wd.dwUnionChoice = WTD_CHOICE_CATALOG;
                wd.pCatalog = &ci;
                result = verify(wd, publisher);
                found = true;
            }
            CryptCATAdminReleaseCatalogContext(admin, cat, 0);
        }
    }
    CryptCATAdminReleaseContext(admin, 0);
    return found;
}

std::string trustError(LONG r) {
    switch (r) {
        case TRUST_E_BAD_DIGEST: return "el archivo se modificó después de firmarlo";
        case CERT_E_UNTRUSTEDROOT: return "el certificado no procede de una entidad de confianza";
        case CERT_E_CHAINING: return "no se pudo comprobar la cadena de certificados";
        case CERT_E_EXPIRED: return "certificado caducado";
        case CERT_E_REVOKED: return "certificado revocado";
        case TRUST_E_EXPLICIT_DISTRUST: return "firmante bloqueado en este equipo";
        default: {
            char buf[32];
            std::snprintf(buf, sizeof buf, "error 0x%08lX", static_cast<unsigned long>(r));
            return buf;
        }
    }
}

}  // namespace

bool listProcesses(std::unordered_map<int, ProcEntry>& out) {
    using NtQsi = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
    static const auto query =
        reinterpret_cast<NtQsi>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    if (!query) return false;
    constexpr ULONG kSystemProcessInformation = 5;
    std::vector<ULONGLONG> buf(64 * 1024);  // 512 KB, alineado a 8
    LONG r = -1;
    for (int attempt = 0; attempt < 6; ++attempt) {
        ULONG need = 0;
        r = query(kSystemProcessInformation, buf.data(), ULONG(buf.size() * 8), &need);
        if (r >= 0) break;
        buf.resize(size_t(need) / 8 + 16 * 1024);
    }
    if (r < 0) return false;
    const auto* p = reinterpret_cast<const char*>(buf.data());
    for (;;) {
        const auto* s = reinterpret_cast<const SysProcess*>(p);
        const int pid = int(reinterpret_cast<ULONG_PTR>(s->ProcessId));
        ProcEntry e;
        e.ppid = int(reinterpret_cast<ULONG_PTR>(s->ParentProcessId));
        e.name = pid == 4 ? "System" : narrow(s->ImageName.Buffer, int(s->ImageName.Length / sizeof(wchar_t)));
        e.start = uint64_t(s->CreateTime.QuadPart);
        out[pid] = std::move(e);
        if (!s->NextEntryOffset) break;
        p += s->NextEntryOffset;
    }
    return true;
}

void listServices(std::unordered_map<int, std::vector<ServiceEntry>>& out) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return;
    std::vector<ULONGLONG> buf(32 * 1024);  // 256 KB: el máximo que admite la función por llamada
    DWORD resume = 0;
    for (;;) {
        DWORD need = 0, count = 0;
        const BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE,
                                              reinterpret_cast<BYTE*>(buf.data()), DWORD(buf.size() * 8), &need,
                                              &count, &resume, nullptr);
        if (!ok && GetLastError() != ERROR_MORE_DATA) break;
        const auto* s = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
        for (DWORD i = 0; i < count; ++i)
            if (const DWORD pid = s[i].ServiceStatusProcess.dwProcessId)
                out[int(pid)].push_back({narrow(s[i].lpServiceName), narrow(s[i].lpDisplayName)});
        if (ok || count == 0) break;
    }
    CloseServiceHandle(scm);
}

bool signaturesSupported() { return true; }

Signature verifySignature(const std::string& path) {
    Signature out;
    const std::wstring w = std::filesystem::u8path(readablePath(path)).wstring();
    const HANDLE file = CreateFileW(w.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    nullptr, OPEN_EXISTING, 0, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        out.st = Signature::St::NoAccess;
        out.detail = "no se pudo leer el ejecutable (error " + std::to_string(GetLastError()) + ")";
        return out;
    }
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof fi;
    fi.pcwszFilePath = w.c_str();
    fi.hFile = file;
    WINTRUST_DATA wd{};
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    LONG r = verify(wd, out.publisher);
    if (r == TRUST_E_NOSIGNATURE || r == TRUST_E_SUBJECT_FORM_UNKNOWN || r == TRUST_E_PROVIDER_UNKNOWN) {
        out.publisher.clear();
        r = TRUST_E_NOSIGNATURE;
        LONG cat = 0;
        if (verifyCatalog(BCRYPT_SHA256_ALGORITHM, file, w, cat, out.publisher) ||
            verifyCatalog(BCRYPT_SHA1_ALGORITHM, file, w, cat, out.publisher))  // catálogos antiguos
            r = cat;
    }
    CloseHandle(file);
    if (r == ERROR_SUCCESS) {
        out.st = Signature::St::Signed;
    } else if (r == TRUST_E_NOSIGNATURE) {
        out.st = Signature::St::Unsigned;
    } else {
        out.st = Signature::St::Invalid;
        out.detail = trustError(r);
    }
    return out;
}

// ------------------------------------------------------------------ ficha de un proceso

namespace {

struct HandleCloser {
    void operator()(HANDLE h) const { CloseHandle(h); }
};
using Handle = std::unique_ptr<void, HandleCloser>;

std::wstring wide(const std::string& s) {
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0);
    std::wstring w(size_t(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), w.data(), n);
    return w;
}

uint64_t ticks(const FILETIME& t) { return uint64_t(t.dwHighDateTime) << 32 | t.dwLowDateTime; }

std::string commandLine(HANDLE process) {
    using NtQip = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static const auto query =
        reinterpret_cast<NtQip>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    if (!query) return {};
    constexpr ULONG kProcessCommandLineInformation = 60;  // Windows 8.1 o posterior
    ULONG need = 0;
    query(process, kProcessCommandLineInformation, nullptr, 0, &need);
    if (!need) return {};
    std::vector<ULONGLONG> buf(need / 8 + 2);
    if (query(process, kProcessCommandLineInformation, buf.data(), ULONG(buf.size() * 8), &need) < 0) return {};
    struct Text { USHORT Length, MaximumLength; PWSTR Buffer; };
    const auto* t = reinterpret_cast<const Text*>(buf.data());
    return narrow(t->Buffer, int(t->Length / sizeof(wchar_t)));
}

void readToken(HANDLE process, ProcExtra& out) {
    HANDLE raw = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY, &raw)) return;
    const Handle token(raw);
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    if (GetTokenInformation(token.get(), TokenElevation, &elevation, sizeof elevation, &size)) out.elevated = elevation.TokenIsElevated ? 1 : 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
    std::vector<ULONGLONG> buf(size / 8 + 1);
    if (!size || !GetTokenInformation(token.get(), TokenUser, buf.data(), DWORD(buf.size() * 8), &size)) return;
    const PSID sid = reinterpret_cast<const TOKEN_USER*>(buf.data())->User.Sid;
    wchar_t name[256], domain[256];
    DWORD nameLen = 256, domainLen = 256;
    SID_NAME_USE use;
    LPWSTR text = nullptr;
    if (LookupAccountSidW(nullptr, sid, name, &nameLen, domain, &domainLen, &use)) {
        out.user = narrow(domain) + "\\" + narrow(name);
    } else if (ConvertSidToStringSidW(sid, &text)) {
        out.user = narrow(text);
        LocalFree(text);
    }
}

void readVersion(const std::wstring& path, ProcExtra& out) {
    DWORD ignored = 0;
    const DWORD size = GetFileVersionInfoSizeW(path.c_str(), &ignored);
    std::vector<char> buf(size);
    if (!size || !GetFileVersionInfoW(path.c_str(), 0, size, buf.data())) return;
    struct Lang { WORD language, codepage; };
    Lang* lang = nullptr;
    UINT len = 0;
    Lang use{0x0409, 1200};
    if (VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation", reinterpret_cast<void**>(&lang), &len) && len >= sizeof(Lang)) use = *lang;
    auto field = [&](const wchar_t* name) {
        wchar_t key[128];
        swprintf_s(key, L"\\StringFileInfo\\%04x%04x\\%s", use.language, use.codepage, name);
        wchar_t* value = nullptr;
        return VerQueryValueW(buf.data(), key, reinterpret_cast<void**>(&value), &len) && len ? narrow(value) : std::string();
    };
    out.description = field(L"FileDescription");
    out.product = field(L"ProductName");
    out.version = field(L"FileVersion");
}

}  // namespace

void readProcessExtra(int pid, const std::string& path, ProcExtra& out) {
    if (!path.empty()) readVersion(std::filesystem::u8path(readablePath(path)).wstring(), out);
    const Handle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, DWORD(pid)));
    if (!h) return;
    out.commandLine = commandLine(h.get());
    readToken(h.get(), out);
    FILETIME created, exited, kernel, user;
    if (GetProcessTimes(h.get(), &created, &exited, &kernel, &user)) {
        out.started = double(ticks(created)) / 1e7 - 11644473600.0;  // de 1601 a 1970
        out.cpuSeconds = double(ticks(kernel) + ticks(user)) / 1e7;
    }
    PROCESS_MEMORY_COUNTERS_EX mem{};
    if (GetProcessMemoryInfo(h.get(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&mem), sizeof mem)) {
        out.memory = int64_t(mem.WorkingSetSize);
        out.privateMemory = int64_t(mem.PrivateUsage);
    }
    DWORD handles = 0;
    if (GetProcessHandleCount(h.get(), &handles)) out.handles = int(handles);
    USHORT machine = 0, native = 0;
    if (IsWow64Process2(h.get(), &machine, &native)) {
        const USHORT m = machine ? machine : native;
        out.arch = m == IMAGE_FILE_MACHINE_AMD64 ? "x64" : m == IMAGE_FILE_MACHINE_I386 ? "x86" : m == IMAGE_FILE_MACHINE_ARM64 ? "ARM64" : "";
    }
    // El número de hilos solo lo da la lista completa de procesos.
    using NtQsi = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
    const auto query = reinterpret_cast<NtQsi>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    std::vector<ULONGLONG> buf(256 * 1024);
    if (!query || query(5, buf.data(), ULONG(buf.size() * 8), nullptr) < 0) return;
    for (const auto* p = reinterpret_cast<const char*>(buf.data());;) {
        const auto* s = reinterpret_cast<const SysProcess*>(p);
        if (int(reinterpret_cast<ULONG_PTR>(s->ProcessId)) == pid) out.threads = int(s->NumberOfThreads);
        if (!s->NextEntryOffset) break;
        p += s->NextEntryOffset;
    }
}

bool launchWithKeyLog(const std::string& exe, const std::string& args, const std::string& keyFile, std::string& err) {
    const std::wstring file = wide(exe);
    std::wstring cmd = L"\"" + file + L"\" " + wide(args);
    const std::wstring dir = std::filesystem::path(file).parent_path().wstring();
    STARTUPINFOW si{};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi{};

    // Como administrador, el programa se abre con el usuario normal: el del escritorio (explorer.exe).
    Handle token;
    if (isElevated()) {
        DWORD shellPid = 0;
        GetWindowThreadProcessId(GetShellWindow(), &shellPid);
        const Handle shell(shellPid ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, shellPid) : nullptr);
        HANDLE raw = nullptr, primary = nullptr;
        if (shell && OpenProcessToken(shell.get(), TOKEN_DUPLICATE, &raw)) {
            const Handle source(raw);
            if (DuplicateTokenEx(source.get(), TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
                                 nullptr, SecurityImpersonation, TokenPrimary, &primary))
                token.reset(primary);
        }
        if (!token) {
            err = "no se pudo abrir sin permisos de administrador";
            return false;
        }
    }

    void* base = nullptr;
    HANDLE self = nullptr;
    if (!token) OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &self);
    const Handle own(self);
    if (!CreateEnvironmentBlock(&base, token ? token.get() : self, FALSE)) {
        err = "no se pudo preparar el entorno (error " + std::to_string(GetLastError()) + ")";
        return false;
    }
    std::wstring env;  // "NOMBRE=valor\0...\0\0"
    for (const wchar_t* p = static_cast<const wchar_t*>(base); *p; p += wcslen(p) + 1)
        if (_wcsnicmp(p, L"SSLKEYLOGFILE=", 14) != 0) env.append(p, wcslen(p) + 1);
    DestroyEnvironmentBlock(base);
    env += L"SSLKEYLOGFILE=" + wide(keyFile);
    env.append(2, L'\0');

    const DWORD flags = CREATE_UNICODE_ENVIRONMENT;
    const BOOL ok = token ? CreateProcessWithTokenW(token.get(), 0, file.c_str(), cmd.data(), flags, env.data(), dir.c_str(), &si, &pi)
                          : CreateProcessW(file.c_str(), cmd.data(), nullptr, nullptr, FALSE, flags, env.data(), dir.c_str(), &si, &pi);
    if (!ok) {
        err = "Windows no pudo abrirlo (error " + std::to_string(GetLastError()) + ")";
        return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

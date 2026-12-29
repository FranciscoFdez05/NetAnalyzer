// Windows: árbol de procesos (NtQuerySystemInformation), servicios (SCM) y firma Authenticode (WinVerifyTrust).
// Nada de esto requiere administrador ni usa la red.
#include "core/common.h"
#include "core/procinfo.h"

#include <windows.h>
#include <bcrypt.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mscat.h>

#include <cstdio>
#include <filesystem>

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

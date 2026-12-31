// Instalación de actualizaciones en Windows: ejecuta el instalador o, en el portable, cambia el .exe por el nuevo.
#include <windows.h>

#include <filesystem>
#include <vector>

#include "core/sha256.h"
#include "core/updater.h"

namespace fs = std::filesystem;

namespace {
// El AppId de installer/netanalyzer.iss.
const wchar_t* const kUninstallKey =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{7D0B9A53-6C1E-4F0B-9B7E-2E5C4A8F1D36}_is1";

std::string failed(const char* what) { return std::string(what) + " (error " + std::to_string(GetLastError()) + ")"; }

bool launch(const fs::path& exe, const std::wstring& args) {
    std::wstring cmd = L"\"" + exe.wstring() + L"\" " + args;
    STARTUPINFOW si{};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) return false;
    AllowSetForegroundWindow(pi.dwProcessId);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}
}  // namespace

PackageKind detectPackage(const std::string& exe) {
    wchar_t dir[1024] = {0};
    DWORD size = sizeof dir;
    if (RegGetValueW(HKEY_CURRENT_USER, kUninstallKey, L"InstallLocation", RRF_RT_REG_SZ, nullptr, dir, &size) == ERROR_SUCCESS) {
        std::error_code ec;
        if (fs::equivalent(fs::path(dir), fs::u8path(exe).parent_path(), ec) && !ec) return PackageKind::Installer;
    }
    return PackageKind::Portable;
}

bool applyUpdate(PackageKind kind, const std::string& file, const std::string& sha256, const std::string& exe,
                 const std::string& staging, std::string& err) {
    const fs::path src = fs::u8path(file), dst = fs::u8path(exe);
    // Abierto sin permitir escritura ni borrado: lo que se comprueba es lo que se ejecuta.
    HANDLE lock = CreateFileW(src.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (lock == INVALID_HANDLE_VALUE) {
        err = failed("no se puede leer la descarga");
        return false;
    }
    if (sha256File(file) != sha256) {
        CloseHandle(lock);
        err = "la descarga ha cambiado en el disco";
        return false;
    }
    if (kind == PackageKind::Installer) {
        // /SILENT muestra el progreso y los errores, sin preguntas. RELAUNCH lo entiende netanalyzer.iss.
        const bool ok = launch(src, L"/SILENT /NOCANCEL /RELAUNCH=1 /DIR=\"" + dst.parent_path().wstring() + L"\"");
        if (!ok) err = failed("no se pudo abrir el instalador");
        CloseHandle(lock);
        return ok;
    }
    CloseHandle(lock);  // para poder moverlo
    // Windows no deja borrar un .exe en uso, pero sí cambiarlo de sitio.
    const fs::path old = fs::u8path(staging) / "anterior.exe";
    if (!MoveFileExW(dst.c_str(), old.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        err = failed("no se puede sustituir el programa");
        return false;
    }
    if (!MoveFileExW(src.c_str(), dst.c_str(), 0)) {
        err = failed("no se puede copiar la versión nueva");
    } else if (launch(dst, L"--updated")) {
        return true;
    } else {
        err = failed("no se pudo abrir la versión nueva");
    }
    MoveFileExW(old.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING);
    return false;
}

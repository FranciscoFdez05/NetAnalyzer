// Instalación de actualizaciones en Linux: extrae el ejecutable del .tar.gz y lo cambia por el actual.
// En macOS no se publica ejecutable, así que solo se avisa de que hay versión nueva.
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <filesystem>
#include <system_error>

#include "core/sha256.h"
#include "core/updater.h"

extern char** environ;
namespace fs = std::filesystem;

PackageKind detectPackage(const std::string&) {
#ifdef __APPLE__
    return PackageKind::None;
#else
    return PackageKind::Tarball;
#endif
}

bool applyUpdate(PackageKind, const std::string& file, const std::string& sha256, const std::string& exe,
                 const std::string& staging, std::string& err) {
    if (sha256File(file) != sha256) {
        err = "la descarga ha cambiado en el disco";
        return false;
    }
    std::string args[] = {"tar", "-xzf", file, "-C", staging, "--strip-components=1", "--no-same-owner"};
    char* argv[8] = {};
    for (int i = 0; i < 7; ++i) argv[i] = args[i].data();
    pid_t pid = 0;
    int status = 0;
    if (const int e = posix_spawnp(&pid, "tar", nullptr, nullptr, argv, environ)) {
        err = "no se pudo ejecutar tar: " + std::generic_category().message(e);
        return false;
    }
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    const std::string fresh = staging + "/NetAnalyzer";
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 || access(fresh.c_str(), X_OK) != 0) {
        err = "no se pudo extraer la descarga";
        return false;
    }
    std::error_code ec;
    fs::rename(fresh, exe, ec);  // atómico; esta copia sigue funcionando con el archivo antiguo
    if (ec) {
        err = "no se puede sustituir el programa: " + ec.message();
        return false;
    }
    // Doble fork para no dejar procesos zombi.
    const char* path = exe.c_str();
    const pid_t child = fork();
    if (child == 0) {
        if (fork() == 0) {
            for (int fd = 3; fd < 1024; ++fd) fcntl(fd, F_SETFD, FD_CLOEXEC);
            execl(path, path, "--updated", static_cast<char*>(nullptr));
            _exit(127);
        }
        _exit(0);
    }
    if (child < 0) {
        err = "actualizado, pero hay que abrirlo a mano";
        return false;
    }
    waitpid(child, nullptr, 0);
    return true;
}

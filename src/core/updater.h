// Actualizaciones desde las releases de GitHub: busca la última versión, descarga el archivo que corresponde a este
// equipo, lo comprueba con SHA256SUMS y lo instala. Nunca descarga ni instala nada sin que lo pida el usuario.
#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>

// Cómo está puesto el programa en este equipo: decide qué archivo de la release le toca.
enum class PackageKind { None, Installer, Portable, Tarball };

struct Release {
    std::string version;  // "1.3.0"
    std::string tag;      // "v1.3.0"
    std::string notes;    // novedades, en texto plano
    std::string asset;    // archivo para este equipo ("" si la release no lo tiene)
    uint64_t size = 0;
};

// ---- partes sin red (también para los tests)
// Compara versiones X.Y.Z: <0, 0 o >0. Una versión que no se entiende es menor que cualquiera.
int compareVersions(const std::string& a, const std::string& b);
std::string packageName(PackageKind kind, const std::string& arch, const std::string& version);
// Interpreta la respuesta de /releases/latest. false si no es una release válida.
bool parseRelease(const std::string& json, PackageKind kind, const std::string& arch, Release& out);
// SHA-256 de `name` en un archivo SHA256SUMS; "" si no está.
std::string findChecksum(const std::string& sums, const std::string& name);
std::string plainNotes(const std::string& markdown);

class Updater {
public:
    enum class St { Idle, Checking, UpToDate, Available, Downloading, Ready };
    struct Status {
        St st = St::Idle;
        Release release;
        uint64_t done = 0;    // bytes descargados
        double checked = 0;   // última comprobación correcta
        std::string error;    // del último intento
    };

    // `justUpdated`: se acaba de abrir tras actualizarse, así que se borran ya los archivos sobrantes.
    explicit Updater(bool justUpdated);

    void check();
    void download();
    void cancel() { cancel_ = true; }
    // Sustituye el programa y abre la versión nueva. Si devuelve true hay que cerrar esta.
    bool install(std::string& err);

    Status status() const;
    PackageKind kind() const { return kind_; }
    uint64_t generation() const { return generation_; }
    static std::string releasesUrl();

private:
    void runCheck();
    void runDownload(Release r);
    void finish(St st, const std::string& error);
    std::string file(const Release& r) const;

    const std::string exe_;
    const PackageKind kind_;
    std::string staging_;  // carpeta temporal de la descarga
    mutable std::mutex mutex_;
    Status s_;
    std::string sha_;      // hash esperado del archivo descargado
    std::atomic<bool> cancel_{false};
    std::atomic<uint64_t> done_{0};
    std::atomic<uint64_t> generation_{0};
};

// ---- dependiente del SO (updater_<so>.cpp). Rutas en UTF-8.
PackageKind detectPackage(const std::string& exe);
// Comprueba el hash de `file`, sustituye `exe` y abre la versión nueva con --updated. Si falla, deja la actual.
bool applyUpdate(PackageKind kind, const std::string& file, const std::string& sha256, const std::string& exe,
                 const std::string& staging, std::string& err);

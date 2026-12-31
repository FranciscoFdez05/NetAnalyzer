#include "core/updater.h"

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <sstream>
#include <thread>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

#include <nlohmann/json.hpp>

#include "core/collector.h"  // processPath
#include "core/common.h"
#include "core/http.h"
#include "core/sha256.h"

namespace fs = std::filesystem;

namespace {
const char* const kRepo = "/FranciscoFdez05/NetAnalyzer";
const uint64_t kMaxSize = 200ull * 1024 * 1024;

#if defined(_M_X64) || defined(__x86_64__)
const char* const kArch = "x64";
#elif defined(_M_ARM64) || defined(__aarch64__)
const char* const kArch = "arm64";
#elif defined(_WIN32) && defined(_M_IX86)
const char* const kArch = "x86";
#else
const char* const kArch = "";  // no se publica
#endif

bool parseVersion(const std::string& s, int (&v)[3]) {
    int used = 0;
    return s.size() < 20 && s.find_first_not_of("0123456789.") == std::string::npos &&
           std::sscanf(s.c_str(), "%6d.%6d.%6d%n", &v[0], &v[1], &v[2], &used) == 3 && size_t(used) == s.size();
}

std::string ownPath() {
#ifdef _WIN32
    return processPath(int(GetCurrentProcessId()));
#else
    return processPath(int(getpid()));
#endif
}

std::string httpProblem(const HttpResponse& r) {
    if (r.status == 0) return r.error.empty() ? "sin conexión" : r.error;
    if (r.status == 403 || r.status == 429) return "GitHub ha limitado las consultas; prueba más tarde";
    return "GitHub respondió con el código " + std::to_string(r.status);
}
}  // namespace

int compareVersions(const std::string& a, const std::string& b) {
    int va[3] = {-1, 0, 0}, vb[3] = {-1, 0, 0};
    if (!parseVersion(a, va)) va[0] = -1;
    if (!parseVersion(b, vb)) vb[0] = -1;
    if (va[0] < 0 || vb[0] < 0) return (vb[0] < 0) - (va[0] < 0);
    for (int i = 0; i < 3; ++i)
        if (va[i] != vb[i]) return va[i] < vb[i] ? -1 : 1;
    return 0;
}

std::string packageName(PackageKind kind, const std::string& arch, const std::string& version) {
    if (arch.empty()) return {};
    switch (kind) {
        case PackageKind::Installer: return "NetAnalyzer-" + version + "-win-" + arch + "-setup.exe";
        case PackageKind::Portable: return "NetAnalyzer-" + version + "-win-" + arch + "-portable.exe";
        case PackageKind::Tarball: return "netanalyzer-" + version + "-linux-" + arch + ".tar.gz";
        default: return {};
    }
}

bool parseRelease(const std::string& json, PackageKind kind, const std::string& arch, Release& out) {
    const auto j = nlohmann::json::parse(json, nullptr, false);
    if (!j.is_object()) return false;
    auto str = [](const nlohmann::json& o, const char* key) {
        const auto it = o.find(key);
        return it != o.end() && it->is_string() ? it->get<std::string>() : std::string();
    };
    out = {};
    out.tag = str(j, "tag_name");
    out.version = !out.tag.empty() && out.tag[0] == 'v' ? out.tag.substr(1) : out.tag;
    int v[3];
    if (!parseVersion(out.version, v)) return false;  // además, así la etiqueta es segura en una ruta
    out.notes = plainNotes(str(j, "body"));
    const std::string name = packageName(kind, arch, out.version);
    if (const auto assets = j.find("assets"); !name.empty() && assets != j.end() && assets->is_array())
        for (const auto& a : *assets) {
            if (!a.is_object() || str(a, "name") != name) continue;
            const auto size = a.find("size");
            if (size == a.end() || !size->is_number_unsigned()) continue;
            out.size = size->get<uint64_t>();
            if (out.size > 0 && out.size <= kMaxSize) out.asset = name;
        }
    return true;
}

std::string findChecksum(const std::string& sums, const std::string& name) {
    std::istringstream in(sums);
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream fields(line);
        std::string hash, file;
        if (!(fields >> hash >> file)) continue;
        if (file[0] == '*') file.erase(0, 1);  // modo binario de sha256sum
        if (file == name && hash.size() == 64 && hash.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos)
            return toLower(hash);
    }
    return {};
}

std::string plainNotes(const std::string& markdown) {
    std::istringstream in(markdown);
    std::string line, out;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("### Instalaci", 0) == 0) break;  // quien ya lo tiene no necesita cómo instalarlo
        const bool title = !line.empty() && line[0] == '#';
        std::string text;
        for (size_t i = title ? line.find_first_not_of("# ") : 0; i < line.size(); ++i) {
            if (line[i] == '`' || line[i] == '*') continue;
            if (line[i] == '[') {  // [texto](enlace) -> texto
                const size_t mid = line.find("](", i), end = mid == std::string::npos ? mid : line.find(')', mid);
                if (end != std::string::npos) {
                    text += line.substr(i + 1, mid - i - 1);
                    i = end;
                    continue;
                }
            }
            text += line[i];
        }
        if (title && !out.empty() && out.compare(out.size() - 1, 1, "\n") == 0 &&
            (out.size() < 2 || out[out.size() - 2] != '\n'))
            out += '\n';
        if (text.empty() && (out.empty() || (out.size() > 1 && out[out.size() - 2] == '\n'))) continue;
        out += text + '\n';
    }
    while (!out.empty() && out.back() == '\n') out.pop_back();
    return out;
}

// ------------------------------------------------------------------ Updater

std::string Updater::releasesUrl() { return std::string("https://github.com") + kRepo + "/releases/latest"; }

Updater::Updater(bool justUpdated) : exe_(ownPath()), kind_(exe_.empty() ? PackageKind::None : detectPackage(exe_)) {
    if (kind_ == PackageKind::None) return;
    std::error_code ec;
    if (kind_ == PackageKind::Installer) {
        const fs::path tmp = fs::temp_directory_path(ec);
        if (!ec) staging_ = (tmp / "NetAnalyzer-update").u8string();
    } else {
        staging_ = exe_ + ".update";  // junto al ejecutable: así sustituirlo es solo cambiar nombres
    }
    if (staging_.empty()) return;
    std::thread([dir = fs::u8path(staging_), justUpdated] {
        // La versión anterior o el instalador pueden tardar en cerrarse. Si no se acaba de actualizar, puede ser la
        // descarga de otra ventana: solo se borra lo antiguo.
        std::error_code e;
        for (int i = 0; i < 60 && fs::exists(dir, e); ++i) {
            const auto age = fs::file_time_type::clock::now() - fs::last_write_time(dir, e);
            if (!justUpdated && (e || age < std::chrono::hours(1))) return;
            fs::remove_all(dir, e);
            if (!e) return;
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
    }).detach();
}

Updater::Status Updater::status() const {
    std::lock_guard<std::mutex> lock(mutex_);
    Status s = s_;
    s.done = done_;
    return s;
}

std::string Updater::file(const Release& r) const { return (fs::u8path(staging_) / r.asset).u8string(); }

void Updater::finish(St st, const std::string& error) {
    std::lock_guard<std::mutex> lock(mutex_);
    s_.st = st;
    s_.error = error;
    ++generation_;
}

void Updater::check() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (s_.st == St::Checking || s_.st == St::Downloading || s_.st == St::Ready) return;
        s_.st = St::Checking;
        s_.error.clear();
        ++generation_;
    }
    std::thread([this] { runCheck(); }).detach();
}

void Updater::runCheck() {
    // Si falla, lo que ya se sabía sigue valiendo.
    const St before = compareVersions(status().release.version, NETANALYZER_VERSION) > 0 ? St::Available : St::Idle;
    const HttpResponse r = httpsGet("api.github.com", std::string("/repos") + kRepo + "/releases/latest", {});
    if (r.status != 200) return finish(before, httpProblem(r));
    Release rel;
    if (!parseRelease(r.body, kind_, kArch, rel)) return finish(before, "GitHub dio una respuesta inesperada");
    const bool newer = compareVersions(rel.version, NETANALYZER_VERSION) > 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        s_.release = std::move(rel);
        s_.checked = nowSeconds();
    }
    finish(newer ? St::Available : St::UpToDate, "");
}

void Updater::download() {
    Release r;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (s_.st != St::Available || s_.release.asset.empty() || staging_.empty()) return;
        s_.st = St::Downloading;
        s_.error.clear();
        r = s_.release;
        cancel_ = false;
        done_ = 0;
        ++generation_;
    }
    std::thread([this, r] { runDownload(r); }).detach();
}

void Updater::runDownload(Release r) {
    const fs::path dir = fs::u8path(staging_);
    std::error_code ec;
    auto fail = [&](const std::string& error) {
        std::error_code ignored;
        fs::remove_all(dir, ignored);
        finish(St::Available, cancel_ ? "" : error);
    };
    fs::remove_all(dir, ec);
    if (!fs::create_directories(dir, ec))
        return fail("no se puede escribir en " + dir.parent_path().u8string());

    const std::string base = std::string(kRepo) + "/releases/download/" + r.tag + "/";
    const HttpResponse sums = httpsGet("github.com", base + "SHA256SUMS", {});
    if (sums.status != 200) return fail(httpProblem(sums));
    const std::string sha = findChecksum(sums.body, r.asset);
    if (sha.empty()) return fail("la versión no incluye el hash de " + r.asset);

    double last = 0;
    const HttpResponse got = httpsDownload("github.com", base + r.asset, file(r), r.size, [&](uint64_t done) {
        done_ = done;
        if (const double t = nowSeconds(); t - last > 0.1 || t < last) {
            last = t;
            ++generation_;
        }
        return !cancel_;
    });
    if (got.status != 200) return fail(httpProblem(got));
    if (fs::file_size(dir / fs::u8path(r.asset), ec) != r.size || ec) return fail("la descarga se cortó");
    if (sha256File(file(r)) != sha) return fail("el archivo descargado no coincide con su SHA-256");
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sha_ = sha;
    }
    finish(St::Ready, "");
}

bool Updater::install(std::string& err) {
    Status s = status();
    if (s.st != St::Ready) {
        err = "no hay nada descargado";
        return false;
    }
    if (applyUpdate(kind_, file(s.release), sha_, exe_, staging_, err)) return true;
    finish(St::Available, err);  // se vuelve a descargar desde cero
    return false;
}

#include "core/procinfo.h"

#include <chrono>
#include <filesystem>
#include <thread>

#include "core/common.h"

namespace {

constexpr double kRecheck = 60;  // los PID se reutilizan y los servicios cambian de proceso
constexpr size_t kMaxProcs = 4096, kMaxSigns = 4096;

// Fecha y tamaño del archivo: si cambian (una actualización) hay que volver a comprobar la firma.
std::string fileStamp(const std::string& path) {
    std::error_code ec;
    const auto p = std::filesystem::u8path(path);
    const auto size = std::filesystem::file_size(p, ec);
    if (ec) return {};
    const auto time = std::filesystem::last_write_time(p, ec);
    if (ec) return {};
    return std::to_string(size) + ":" + std::to_string(static_cast<long long>(time.time_since_epoch().count()));
}

bool sameDetails(const ProcDetails& a, const ProcDetails& b) {
    return a.ready == b.ready && a.ppid == b.ppid && a.parent == b.parent && a.ancestors == b.ancestors && a.services == b.services &&
           a.serviceNames == b.serviceNames;
}

}  // namespace

std::string Signature::label() const {
    switch (st) {
        case St::Signed: return publisher.empty() ? "firmado" : publisher;
        case St::Unsigned: return "sin firmar";
        case St::Invalid: return "firma no válida";
        case St::NoAccess: return "sin acceso";
        case St::Pending: return "...";
        default: return {};
    }
}

std::string ProcDetails::parentLabel() const {
    if (ppid <= 0) return {};
    return parent.empty() ? "(terminado)" : parent;
}

std::string ProcDetails::servicesLabel() const {
    std::string out;
    for (size_t i = 0; i < services.size() && i < 2; ++i) out += (i ? ", " : "") + services[i];
    if (services.size() > 2) out += " +" + std::to_string(services.size() - 2);
    return out;
}

ProcDetails describeProcess(int pid, const std::unordered_map<int, ProcEntry>& procs,
                            const std::unordered_map<int, std::vector<ServiceEntry>>& services) {
    ProcDetails d;
    d.ready = true;
    const auto it = procs.find(pid);
    if (it == procs.end()) return d;  // ya terminó
    d.ppid = it->second.ppid;
    const auto parent = procs.find(d.ppid);
    if (d.ppid > 0 && parent != procs.end() && parent->second.start <= it->second.start) d.parent = parent->second.name;
    for (const auto& up : processAncestors(pid, procs)) d.ancestors.push_back(up.first);
    if (const auto s = services.find(pid); s != services.end()) {
        for (const ServiceEntry& e : s->second) {
            d.services.push_back(e.name);
            d.serviceNames.push_back(e.display);
        }
    }
    return d;
}

std::vector<std::pair<int, std::string>> processAncestors(int pid, const std::unordered_map<int, ProcEntry>& procs) {
    std::vector<std::pair<int, std::string>> out;
    auto it = procs.find(pid);
    while (it != procs.end() && out.size() < 32) {
        const auto parent = procs.find(it->second.ppid);
        // Más nuevo que el hijo: el PID se ha reutilizado y ya no es su padre.
        if (it->second.ppid <= 0 || parent == procs.end() || parent == it || parent->second.start > it->second.start) break;
        out.push_back({parent->first, parent->second.name});
        it = parent;
    }
    return out;
}

ProcExtra processCard(int pid, const std::string& path) {
    ProcExtra out;
    std::unordered_map<int, ProcEntry> procs;
    listProcesses(procs);
    out.running = procs.count(pid) > 0;
    if (out.running) {
        readProcessExtra(pid, path, out);
        out.ancestors = processAncestors(pid, procs);
    }
    if (path.empty()) return out;
    std::error_code ec;
    const auto p = std::filesystem::u8path(readablePath(path));
    if (const auto size = std::filesystem::file_size(p, ec); !ec) out.fileSize = int64_t(size);
    if (const auto time = std::filesystem::last_write_time(p, ec); !ec)  // C++17 no convierte entre relojes: se compara con ahora
        out.fileModified = nowSeconds() - std::chrono::duration<double>(std::filesystem::file_time_type::clock::now() - time).count();
    return out;
}

ProcInfo::ProcInfo() {
    std::thread([this] { processLoop(); }).detach();
    if (signaturesSupported()) std::thread([this] { signLoop(); }).detach();
}

ProcDetails ProcInfo::lookup(int pid, const std::string& name, const std::string& path) {
    if (pid <= 0) return {};
    const double now = nowSeconds();
    std::lock_guard<std::mutex> lk(mutex_);
    ProcDetails out;
    const auto it = procs_.find(pid);
    const bool known = it != procs_.end() && it->second.name == name;
    if (known) out = it->second.d;
    if (!known || now - it->second.checkedAt > kRecheck) {
        wanted_[pid] = name;
        procCv_.notify_one();
    }
    if (path.empty() || !signaturesSupported()) return out;
    const auto s = signs_.find(path);
    if (s != signs_.end()) out.sign = s->second.sign;
    else out.sign.st = Signature::St::Pending;
    if ((s == signs_.end() || now - s->second.checkedAt > kRecheck) && signPending_.insert(path).second) {
        signQueue_.push_back(path);
        signCv_.notify_one();
    }
    return out;
}

void ProcInfo::processLoop() {
    for (;;) {
        std::map<int, std::string> wanted;
        {
            std::unique_lock<std::mutex> lk(mutex_);
            procCv_.wait(lk, [this] { return !wanted_.empty(); });
            wanted.swap(wanted_);
        }
        std::unordered_map<int, ProcEntry> procs;
        std::unordered_map<int, std::vector<ServiceEntry>> services;
        const bool ok = listProcesses(procs);
        listServices(services);
        {
            std::lock_guard<std::mutex> lk(mutex_);
            const double now = nowSeconds();
            bool changed = false;
            if (procs_.size() > kMaxProcs)
                for (auto it = procs_.begin(); it != procs_.end();) it = procs.count(it->first) ? std::next(it) : procs_.erase(it);
            for (const auto& [pid, name] : wanted) {
                Entry& e = procs_[pid];
                const bool first = e.checkedAt == 0 || e.name != name;
                const auto p = procs.find(pid);
                e.checkedAt = now;
                if (first) {
                    e.name = name;
                    e.start = 0;
                    e.d = {};
                }
                // Si el proceso (o la lista) ya no está, se conserva lo que se supo de él mientras vivía.
                if (!first && (!ok || p == procs.end())) continue;
                ProcDetails d = describeProcess(pid, procs, services);
                const uint64_t start = p == procs.end() ? 0 : p->second.start;
                if (!first && start == e.start && d.parent.empty()) d.parent = e.d.parent;  // el padre acaba de terminar
                // Si termina uno de en medio, la cadena se corta ahí: se conserva la que se conocía.
                if (!first && start == e.start && d.ancestors.size() < e.d.ancestors.size()) d.ancestors = e.d.ancestors;
                changed |= first || !sameDetails(e.d, d);
                e.d = std::move(d);
                e.start = start;
            }
            if (changed) ++generation_;
        }
        // Agrupa las peticiones seguidas (arrancan varios procesos a la vez) en una sola consulta.
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
}

void ProcInfo::signLoop() {
    for (;;) {
        std::string path, oldStamp;
        {
            std::unique_lock<std::mutex> lk(mutex_);
            signCv_.wait(lk, [this] { return !signQueue_.empty(); });
            path = std::move(signQueue_.front());
            signQueue_.pop_front();
            if (const auto it = signs_.find(path); it != signs_.end()) oldStamp = it->second.stamp;
        }
        const std::string stamp = fileStamp(path);
        const bool same = !stamp.empty() && stamp == oldStamp;
        Signature sign;
        if (!same) sign = verifySignature(path);
        std::lock_guard<std::mutex> lk(mutex_);
        if (signs_.size() > kMaxSigns) signs_.clear();
        SignEntry& e = signs_[path];
        e.checkedAt = nowSeconds();
        if (!same) {
            if (e.sign.st != sign.st || e.sign.publisher != sign.publisher) ++generation_;
            e.sign = std::move(sign);
            e.stamp = stamp;
        }
        signPending_.erase(path);
    }
}

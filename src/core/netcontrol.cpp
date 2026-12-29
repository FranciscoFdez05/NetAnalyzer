#include "core/netcontrol.h"

namespace {

// "C:\\Windows\\System32\\svchost.exe" -> "svchost.exe", en minúsculas
std::string fileName(const std::string& path) {
    const size_t slash = path.find_last_of("/\\");
    return toLower(slash == std::string::npos ? path : path.substr(slash + 1));
}

}  // namespace

std::string blockRuleName(const Block& b, bool outbound) {
    return std::string("NetAnalyzer: ") + (b.program ? "programa " : "IP ") + b.target +
           (outbound ? " (salida)" : " (entrada)");
}

std::string blockRefusal(const Block& b) {
    if (b.program) {
        if (b.target.size() < 4 || b.target[1] != ':') return "No se conoce la ruta del ejecutable.";
        const std::string name = fileName(b.target);
        // Procesos compartidos de Windows: bloquearlos deja al equipo sin DNS, DHCP, actualizaciones o inicio de sesión.
        for (const char* s : {"svchost.exe", "services.exe", "lsass.exe", "wininit.exe", "winlogon.exe", "csrss.exe"})
            if (name == s) return name + " lo comparten muchos servicios de Windows: bloquearlo dejaría al equipo sin red.";
        return {};
    }
    IpAddr ip;
    if (!parseIp(b.target, ip)) return "La dirección no es válida.";
    switch (ipScope(ip)) {
        case Scope::Public:
        case Scope::Private: return {};
        default: return "Solo se pueden bloquear direcciones de otros equipos.";
    }
}

std::string blockWarning(const Block& b) {
    if (b.program) {
        if (toLower(b.target).find(":\\windows\\") == 1)
            return "Es un programa de Windows: alguna función del sistema puede dejar de ir.";
        return {};
    }
    IpAddr ip;
    if (parseIp(b.target, ip) && ipScope(ip) == Scope::Private)
        return "Es una dirección de tu red local. Si es tu router o tu servidor DNS, te quedarás sin Internet.";
    return {};
}

Blocker::Blocker() {
    thread_ = std::thread([this] {
        for (;;) {
            std::function<void()> job;
            {
                std::unique_lock<std::mutex> lk(mutex_);
                cv_.wait(lk, [this] { return stop_ || !jobs_.empty(); });
                if (jobs_.empty()) return;  // un bloqueo confirmado se termina aunque se cierre la ventana
                job = std::move(jobs_.front());
                jobs_.pop_front();
            }
            job();
        }
    });
}

Blocker::~Blocker() {
    {
        std::lock_guard<std::mutex> lk(mutex_);
        stop_ = true;
    }
    cv_.notify_all();
    thread_.join();
}

void Blocker::post(std::function<void()> job) {
    {
        std::lock_guard<std::mutex> lk(mutex_);
        jobs_.push_back(std::move(job));
    }
    cv_.notify_all();
}

void Blocker::reload() {
    State s;
    s.loaded = true;
    listBlocks(s.blocks, s.firewallOn, s.error);
    std::lock_guard<std::mutex> lk(mutex_);
    state_ = std::move(s);
    ++generation_;
}

void Blocker::refresh() {
    post([this] { reload(); });
}

void Blocker::add(const Block& b) {
    post([this, b] {
        std::string err = blockRefusal(b);
        const bool ok = err.empty() && addBlock(b, err);
        {
            std::lock_guard<std::mutex> lk(mutex_);
            messages_.push_back({ok ? "Bloqueado: " + b.target : "No se pudo bloquear: " + err, !ok});
        }
        reload();
    });
}

void Blocker::remove(const Block& b) {
    post([this, b] {
        std::string err;
        const bool ok = removeBlock(b, err);
        {
            std::lock_guard<std::mutex> lk(mutex_);
            messages_.push_back({ok ? "Desbloqueado: " + b.target : "No se pudo desbloquear: " + err, !ok});
        }
        reload();
    });
}

Blocker::State Blocker::state() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return state_;
}

std::vector<Blocker::Message> Blocker::takeMessages() {
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<Message> out;
    out.swap(messages_);
    return out;
}

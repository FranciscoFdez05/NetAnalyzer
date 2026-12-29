#include "core/capture.h"

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <dlfcn.h>
#include <sys/time.h>
#endif

#include <chrono>

#include "core/flow.h"

namespace {

// Lo justo de <pcap.h>, para no necesitar su SDK al compilar.
struct PcapIf {
    PcapIf* next;
    char* name;
    char* description;
    void* addresses;
    unsigned flags;
};
constexpr unsigned kIfLoopback = 1;
struct PcapHeader {
    timeval ts;
    unsigned caplen, len;
};
struct PcapStat { unsigned recv, drop, ifdrop, pad[8]; };
struct BpfProgram {
    unsigned len;
    void* insns;
};
constexpr int kErrBuf = 256;

struct Pcap {
    int (*findalldevs)(PcapIf**, char*) = nullptr;
    void (*freealldevs)(PcapIf*) = nullptr;
    void* (*create)(const char*, char*) = nullptr;
    int (*setSnaplen)(void*, int) = nullptr;
    int (*setPromisc)(void*, int) = nullptr;
    int (*setTimeout)(void*, int) = nullptr;
    int (*setBuffer)(void*, int) = nullptr;
    int (*activate)(void*) = nullptr;
    int (*setNonblock)(void*, int, char*) = nullptr;
    int (*datalink)(void*) = nullptr;
    int (*compile)(void*, BpfProgram*, const char*, int, unsigned) = nullptr;
    int (*setFilter)(void*, BpfProgram*) = nullptr;
    void (*freeCode)(BpfProgram*) = nullptr;
    int (*next)(void*, PcapHeader**, const unsigned char**) = nullptr;
    int (*stats)(void*, PcapStat*) = nullptr;
    char* (*geterr)(void*) = nullptr;
    void (*close)(void*) = nullptr;
    bool ok = false;

    Pcap() {
#ifdef _WIN32
        // Por ruta completa: nunca una DLL que haya junto al programa.
        wchar_t dir[MAX_PATH];
        const UINT n = GetSystemDirectoryW(dir, MAX_PATH);
        if (!n || n >= MAX_PATH) return;
        HMODULE lib = nullptr;
        for (const wchar_t* sub : {L"\\Npcap\\wpcap.dll", L"\\wpcap.dll"})
            if (!lib) lib = LoadLibraryExW((std::wstring(dir) + sub).c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
        auto sym = [lib](const char* name) { return reinterpret_cast<void*>(GetProcAddress(lib, name)); };
#else
        void* lib = nullptr;
        for (const char* name : {"libpcap.so.1", "libpcap.so.0.8", "libpcap.so", "/usr/lib/libpcap.A.dylib"})
            if (!lib) lib = dlopen(name, RTLD_NOW | RTLD_LOCAL);
        auto sym = [lib](const char* name) { return dlsym(lib, name); };
#endif
        if (!lib) return;
        ok = true;
        auto load = [&](auto& fn, const char* name) {
            fn = reinterpret_cast<std::decay_t<decltype(fn)>>(sym(name));
            ok &= fn != nullptr;
        };
        load(findalldevs, "pcap_findalldevs");
        load(freealldevs, "pcap_freealldevs");
        load(create, "pcap_create");
        load(setSnaplen, "pcap_set_snaplen");
        load(setPromisc, "pcap_set_promisc");
        load(setTimeout, "pcap_set_timeout");
        load(setBuffer, "pcap_set_buffer_size");
        load(activate, "pcap_activate");
        load(setNonblock, "pcap_setnonblock");
        load(datalink, "pcap_datalink");
        load(compile, "pcap_compile");
        load(setFilter, "pcap_setfilter");
        load(freeCode, "pcap_freecode");
        load(next, "pcap_next_ex");
        load(stats, "pcap_stats");
        load(geterr, "pcap_geterr");
        load(close, "pcap_close");
    }
};
const Pcap& pcap() {
    static const Pcap p;
    return p;
}

}  // namespace

bool Capture::installed() { return pcap().ok; }

const char* Capture::installHint() {
#if defined(_WIN32)
    return "Para ver el contenido hace falta Npcap, el mismo controlador de captura que usa Wireshark (gratuito para uso personal).";
#elif defined(__APPLE__)
    return "No se encontró libpcap, que viene con macOS.";
#else
    return "Hace falta libpcap (paquete libpcap0.8 o libpcap).";
#endif
}

bool Capture::start(std::string& err) {
    if (running_) return true;
    stop();
    if (!installed()) {
        err = "falta la biblioteca de captura";
        return false;
    }
    stop_ = false;
    packets_ = dropped_ = 0;
    if (openNew(err) == 0) {
        if (err.empty()) err = "no hay ninguna interfaz de red que se pueda escuchar";
        return false;
    }
    err.clear();
    running_ = true;
    watcher_ = std::thread([this] { watch(); });
    return true;
}

void Capture::stop() {
    stop_ = true;
    if (watcher_.joinable()) watcher_.join();
    for (std::thread& t : threads_) t.join();
    threads_.clear();
    names_.clear();
    running_ = false;
}

int Capture::openNew(std::string& err) {
    const Pcap& p = pcap();
    char msg[kErrBuf] = {0};
    PcapIf* list = nullptr;
    if (p.findalldevs(&list, msg) != 0) {
        err = msg;
        return 0;
    }
    int opened = 0;
    for (const PcapIf* d = list; d; d = d->next) {
        const std::string name = d->name;
        // Sin dirección no hay tráfico de este equipo (y se evitan "any", USB, Bluetooth... en Linux).
        if (!d->addresses && !(d->flags & kIfLoopback)) continue;
        if (name == "any") continue;
        {
            std::lock_guard<std::mutex> lk(mutex_);
            if (names_.count(name)) continue;
        }
        void* h = p.create(name.c_str(), msg);
        if (!h) {
            err = msg;
            continue;
        }
        p.setSnaplen(h, 262144);  // los envíos salen del sistema en bloques de hasta 64 KB
        p.setPromisc(h, 0);
        p.setTimeout(h, 100);
        p.setBuffer(h, 16 << 20);
        BpfProgram prog{};
        if (p.activate(h) < 0) {
            err = p.geterr(h);
            p.close(h);
            continue;
        }
        if (p.compile(h, &prog, "tcp or udp or vlan", 1, 0xffffffff) == 0) {
            p.setFilter(h, &prog);
            p.freeCode(&prog);
        }
#ifndef _WIN32
        p.setNonblock(h, 1, msg);  // en Linux el tiempo de espera no siempre se respeta
#endif
        std::lock_guard<std::mutex> lk(mutex_);
        names_.insert(name);
        ++open_;
        ++opened;
        threads_.emplace_back([this, h, name, dev = nextDev_++] { read(h, name, dev); });
    }
    p.freealldevs(list);
    return opened;
}

void Capture::read(void* h, std::string name, int dev) {
    const Pcap& p = pcap();
    const int link = p.datalink(h);
    unsigned lastDrop = 0;
    auto nextStats = std::chrono::steady_clock::now();
    while (!stop_) {
        PcapHeader* head = nullptr;
        const unsigned char* data = nullptr;
        const int r = p.next(h, &head, &data);
        if (r < 0) break;  // la interfaz ha desaparecido
        if (r == 0) {
#ifndef _WIN32
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
#endif
        } else {
            Packet pk;
            if (parsePacket(link, data, head->caplen, pk)) {
                pk.ts = double(head->ts.tv_sec) + double(head->ts.tv_usec) / 1e6;
                pk.dev = dev;
                flows_.add(pk);
                ++packets_;
            }
        }
        if (const auto now = std::chrono::steady_clock::now(); now >= nextStats) {
            nextStats = now + std::chrono::seconds(1);
            PcapStat st{};
            if (p.stats(h, &st) == 0) {
                dropped_ += st.drop - lastDrop;
                lastDrop = st.drop;
            }
        }
    }
    p.close(h);
    --open_;
    std::lock_guard<std::mutex> lk(mutex_);
    names_.erase(name);  // si vuelve, se abrirá de nuevo
}

void Capture::watch() {
    for (int tick = 1; !stop_; ++tick) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        std::string ignored;
        if (tick % 100 == 0) openNew(ignored);
    }
}

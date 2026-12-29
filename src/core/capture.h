// Captura de paquetes de este equipo con libpcap, o con Npcap en Windows. La biblioteca no se incluye: se
// carga la que tenga instalada el sistema. No activa el modo promiscuo: solo se ve el tráfico propio.
#pragma once

#include <atomic>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

class FlowStore;

class Capture {
public:
    explicit Capture(FlowStore& flows) : flows_(flows) {}
    ~Capture() { stop(); }
    Capture(const Capture&) = delete;
    Capture& operator=(const Capture&) = delete;

    static bool installed();         // está libpcap/Npcap
    static const char* installHint();  // qué hacer si no está
    bool start(std::string& err);
    void stop();
    bool running() const { return running_; }
    int devices() const { return open_; }
    uint64_t packets() const { return packets_; }
    uint64_t dropped() const { return dropped_; }  // el sistema no dio abasto

private:
    int openNew(std::string& err);  // abre las interfaces que aún no se escuchan; devuelve cuántas
    void read(void* handle, std::string name, int dev);
    void watch();

    FlowStore& flows_;
    std::atomic<bool> stop_{false}, running_{false};
    std::atomic<int> open_{0};
    std::atomic<uint64_t> packets_{0}, dropped_{0};
    std::mutex mutex_;
    std::set<std::string> names_;       // interfaces abiertas
    std::vector<std::thread> threads_;  // un lector por interfaz
    int nextDev_ = 0;
    std::thread watcher_;               // busca interfaces nuevas (una VPN que se conecta)
};

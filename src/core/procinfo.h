// Datos de cada proceso que ayudan a juzgarlo: quién lo firma, quién lo lanzó y, en Windows, qué
// servicios alberga (svchost.exe). Todo se obtiene del propio equipo, en segundo plano y sin usar la red.
#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

struct Signature {
    enum class St : uint8_t { None, Pending, Signed, Unsigned, Invalid, NoAccess };
    St st = St::None;
    std::string publisher;  // nombre del firmante (Signed y, si se conoce, Invalid)
    std::string detail;     // motivo de Invalid / NoAccess

    std::string label() const;  // texto de la celda y del filtro firma:
};

struct ProcDetails {
    bool ready = false;       // false: aún no se ha consultado
    int ppid = -1;
    std::string parent;       // nombre del proceso padre; vacío si ya terminó
    std::vector<std::string> services;      // nombres cortos ("Dnscache")
    std::vector<std::string> serviceNames;  // nombres descriptivos ("Cliente DNS")
    Signature sign;

    std::string parentLabel() const;
    std::string servicesLabel() const;  // "Dnscache" / "BFE, mpssvc +2"
};

// ---- dependiente del SO (platform/procinfo_<so>.cpp)
struct ProcEntry {
    int ppid = -1;
    std::string name;
    uint64_t start = 0;  // instante de creación en unidades del SO; solo sirve para comparar
};
struct ServiceEntry { std::string name, display; };
bool listProcesses(std::unordered_map<int, ProcEntry>& out);
void listServices(std::unordered_map<int, std::vector<ServiceEntry>>& out);
bool signaturesSupported();
Signature verifySignature(const std::string& path);  // lenta: lee el archivo entero

// Datos de un proceso a partir de la lista completa. El padre se descarta si es más nuevo que el hijo:
// Windows reutiliza los PID y el número puede pertenecer ya a otro programa.
ProcDetails describeProcess(int pid, const std::unordered_map<int, ProcEntry>& procs,
                            const std::unordered_map<int, std::vector<ServiceEntry>>& services);

// Caché con un hilo propio. Como el Resolver, no se destruye: puede haber una firma a medio comprobar al salir.
class ProcInfo {
public:
    ProcInfo();
    ProcInfo(const ProcInfo&) = delete;
    ProcInfo& operator=(const ProcInfo&) = delete;

    // Devuelve lo que se sepa y, si falta algo, lo pide en segundo plano.
    ProcDetails lookup(int pid, const std::string& name, const std::string& path);
    uint64_t generation() const { return generation_; }  // cambia cuando hay datos nuevos

private:
    struct Entry { std::string name; uint64_t start = 0; double checkedAt = 0; ProcDetails d; };
    struct SignEntry { Signature sign; std::string stamp; double checkedAt = 0; };
    void processLoop();
    void signLoop();

    std::mutex mutex_;
    std::condition_variable procCv_, signCv_;
    std::unordered_map<int, Entry> procs_;
    std::map<int, std::string> wanted_;  // PID -> nombre pendientes de consultar
    std::unordered_map<std::string, SignEntry> signs_;
    std::deque<std::string> signQueue_;
    std::unordered_set<std::string> signPending_;
    std::atomic<uint64_t> generation_{1};
};

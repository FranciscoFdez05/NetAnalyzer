// Acciones que cambian la configuración o las conexiones del equipo: cerrar una conexión y bloquear una IP o
// un programa en el cortafuegos de Windows. Solo Windows y con administrador (consultar no lo necesita).
#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "core/common.h"

struct Block {
    bool program = false;  // true: `target` es la ruta de un ejecutable; false: una IP
    std::string target;
    bool enabled = true;   // false si alguien ha desactivado sus reglas desde Windows
    bool operator==(const Block& o) const { return program == o.program && target == o.target; }
};

// Motivo por el que no se debe bloquear (rompería la red del equipo o no tiene sentido), o "" si se puede.
std::string blockRefusal(const Block& b);
// Advertencia para mostrar antes de confirmar, o "".
std::string blockWarning(const Block& b);

// Nombre de las reglas del cortafuegos. Todas llevan además el grupo kFirewallGroup: solo se listan y se
// borran las que lo tienen.
constexpr char kFirewallGroup[] = "NetAnalyzer";
std::string blockRuleName(const Block& b, bool outbound);

// ---- dependiente del SO (platform/netcontrol_<so>.cpp)
bool netControlSupported();
bool canCloseConnection(const Conn& c);  // el sistema permite cerrar esta conexión suelta
bool closeConnection(const Conn& c, std::string& err);
bool listBlocks(std::vector<Block>& out, bool& firewallOn, std::string& err);
bool addBlock(const Block& b, std::string& err);
bool removeBlock(const Block& b, std::string& err);

// Las operaciones del cortafuegos tardan (hay cientos de reglas): van en un hilo.
class Blocker {
public:
    struct State {
        std::vector<Block> blocks;
        bool loaded = false;
        bool firewallOn = true;
        std::string error;  // de la última lectura
    };
    struct Message { std::string text; bool error; };

    Blocker();
    ~Blocker();
    Blocker(const Blocker&) = delete;
    Blocker& operator=(const Blocker&) = delete;

    void refresh();
    void add(const Block& b);
    void remove(const Block& b);
    State state() const;
    std::vector<Message> takeMessages();
    uint64_t generation() const { return generation_; }

private:
    void post(std::function<void()> job);
    void reload();

    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<std::function<void()>> jobs_;
    bool stop_ = false;
    State state_;
    std::vector<Message> messages_;
    std::atomic<uint64_t> generation_{1};
    std::thread thread_;
};

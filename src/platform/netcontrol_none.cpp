// Linux y macOS: cerrar conexiones y bloquear aún no está disponible.
#include "core/netcontrol.h"

namespace {
bool unsupported(std::string& err) {
    err = "no disponible en este sistema";
    return false;
}
}  // namespace

bool netControlSupported() { return false; }
bool canCloseConnection(const Conn&) { return false; }
bool closeConnection(const Conn&, std::string& err) { return unsupported(err); }
bool listBlocks(std::vector<Block>&, bool&, std::string& err) { return unsupported(err); }
bool addBlock(const Block&, std::string& err) { return unsupported(err); }
bool removeBlock(const Block&, std::string& err) { return unsupported(err); }

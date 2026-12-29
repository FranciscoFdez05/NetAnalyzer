// Linux y macOS: la medición de tráfico aún no está disponible.
#include "core/traffic.h"

struct TrafficMonitor::Session {};
TrafficMonitor::TrafficMonitor() = default;
TrafficMonitor::~TrafficMonitor() = default;
bool TrafficMonitor::supported() { return false; }
bool TrafficMonitor::start(std::string& err) {
    err = "no disponible en este sistema";
    return false;
}
void TrafficMonitor::stop() {}

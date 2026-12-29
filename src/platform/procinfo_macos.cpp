// macOS: proceso padre con libproc. La firma de código no se comprueba todavía.
#include "core/procinfo.h"

#include <libproc.h>
#include <sys/proc_info.h>

bool listProcesses(std::unordered_map<int, ProcEntry>& out) {
    int bytes = proc_listpids(PROC_ALL_PIDS, 0, nullptr, 0);
    if (bytes <= 0) return false;
    std::vector<pid_t> pids(size_t(bytes) / sizeof(pid_t) + 64);
    bytes = proc_listpids(PROC_ALL_PIDS, 0, pids.data(), int(pids.size() * sizeof(pid_t)));
    const size_t n = bytes > 0 ? size_t(bytes) / sizeof(pid_t) : 0;
    for (size_t i = 0; i < n; ++i) {
        if (pids[i] <= 0) continue;
        // La variante corta también funciona, sin ser root, con procesos de otros usuarios.
        proc_bsdshortinfo s{};
        if (proc_pidinfo(pids[i], PROC_PIDT_SHORTBSDINFO, 0, &s, sizeof s) < int(sizeof s)) continue;
        ProcEntry e;
        e.ppid = int(s.pbsi_ppid);
        char name[2 * MAXCOMLEN + 1] = {0};
        proc_name(pids[i], name, sizeof name);
        e.name = name[0] ? name : s.pbsi_comm;
        out[pids[i]] = std::move(e);  // start = 0: al morir el padre el hijo pasa a launchd, no hay PID obsoletos
    }
    return !out.empty();
}

void listServices(std::unordered_map<int, std::vector<ServiceEntry>>&) {}
bool signaturesSupported() { return false; }
Signature verifySignature(const std::string&) { return {}; }

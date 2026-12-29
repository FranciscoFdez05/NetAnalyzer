// Linux: proceso padre desde /proc/<pid>/stat. Los ejecutables no llevan firma digital.
#include "core/procinfo.h"

#include <dirent.h>

#include <cstdlib>
#include <fstream>
#include <iterator>
#include <sstream>

bool listProcesses(std::unordered_map<int, ProcEntry>& out) {
    DIR* proc = opendir("/proc");
    if (!proc) return false;
    while (dirent* pe = readdir(proc)) {
        const int pid = std::atoi(pe->d_name);
        if (pid <= 0) continue;
        std::ifstream f("/proc/" + std::to_string(pid) + "/stat");
        const std::string line((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        // "pid (nombre) estado ppid ...": el nombre puede contener espacios y paréntesis.
        const size_t a = line.find('('), b = line.rfind(')');
        if (a == std::string::npos || b == std::string::npos || b < a) continue;
        ProcEntry e;
        e.name = line.substr(a + 1, b - a - 1);
        std::istringstream rest(line.substr(b + 1));
        std::string state, skip;
        rest >> state >> e.ppid;
        for (int field = 5; field < 22; ++field) rest >> skip;
        rest >> e.start;  // campo 22: starttime
        if (rest) out[pid] = std::move(e);
    }
    closedir(proc);
    return !out.empty();
}

void listServices(std::unordered_map<int, std::vector<ServiceEntry>>&) {}
bool signaturesSupported() { return false; }
Signature verifySignature(const std::string&) { return {}; }

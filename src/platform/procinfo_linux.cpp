// Linux: proceso padre desde /proc/<pid>/stat. Los ejecutables no llevan firma digital.
#include "core/procinfo.h"

#include <dirent.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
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

void readProcessExtra(int pid, const std::string&, ProcExtra& out) {
    const std::string dir = "/proc/" + std::to_string(pid);
    auto slurp = [&dir](const char* name) {
        std::ifstream f(dir + name);
        return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    };
    out.commandLine = slurp("/cmdline");
    std::replace(out.commandLine.begin(), out.commandLine.end(), '\0', ' ');
    std::istringstream status(slurp("/status"));
    for (std::string line; std::getline(status, line);) {
        const size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        const std::string key = line.substr(0, colon);
        const long long value = std::atoll(line.c_str() + colon + 1);
        if (key == "VmRSS") out.memory = value * 1024;
        else if (key == "RssAnon") out.privateMemory = value * 1024;
        else if (key == "Threads") out.threads = int(value);
        else if (key == "Uid") {
            std::istringstream ids(line.substr(colon + 1));
            unsigned real = 0, effective = 0;
            ids >> real >> effective;
            out.elevated = effective == 0 ? 1 : 0;
            const passwd* pw = getpwuid(uid_t(effective));
            out.user = pw ? pw->pw_name : std::to_string(effective);
        }
    }
    const std::string stat = slurp("/stat");
    if (const size_t b = stat.rfind(')'); b != std::string::npos) {
        std::istringstream rest(stat.substr(b + 1));
        std::vector<std::string> field;  // field[0] es el campo 3 (estado)
        for (std::string s; rest >> s;) field.push_back(s);
        const double hz = double(sysconf(_SC_CLK_TCK));
        if (field.size() > 19 && hz > 0) {
            out.cpuSeconds = (std::atof(field[11].c_str()) + std::atof(field[12].c_str())) / hz;
            std::ifstream boot("/proc/stat");
            for (std::string line; std::getline(boot, line);)
                if (line.compare(0, 6, "btime ") == 0) out.started = std::atof(line.c_str() + 6) + std::atof(field[19].c_str()) / hz;
        }
    }
    if (DIR* fds = opendir((dir + "/fd").c_str())) {
        out.handles = 0;
        while (const dirent* e = readdir(fds))
            if (e->d_name[0] != '.') ++out.handles;
        closedir(fds);
    }
}

bool launchWithKeyLog(const std::string& exe, const std::string& args, const std::string& keyFile, std::string& err) {
    if (access(exe.c_str(), X_OK) != 0) {
        err = "no existe o no se puede ejecutar";
        return false;
    }
    const char* uid = geteuid() == 0 ? std::getenv("SUDO_UID") : nullptr;
    const char* gid = uid ? std::getenv("SUDO_GID") : nullptr;
    const std::string script = "exec \"$0\" " + args;
    const pid_t child = fork();
    if (child < 0) {
        err = std::strerror(errno);
        return false;
    }
    if (child == 0) {
        // Doble fork: el programa queda a cargo del sistema y no deja un proceso zombi.
        if (fork() != 0) _exit(0);
        setsid();
        if (uid && gid && (setgid(gid_t(std::atoi(gid))) != 0 || setuid(uid_t(std::atoi(uid))) != 0)) _exit(1);  // con sudo: el usuario original
        setenv("SSLKEYLOGFILE", keyFile.c_str(), 1);
        execl("/bin/sh", "sh", "-c", script.c_str(), exe.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }
    int status = 0;
    waitpid(child, &status, 0);
    return true;
}

// macOS: proceso padre con libproc. La firma de código no se comprueba todavía.
#include "core/procinfo.h"

#include <libproc.h>
#include <mach/mach_time.h>
#include <pwd.h>
#include <sys/proc_info.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>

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

void readProcessExtra(int pid, const std::string&, ProcExtra& out) {
    proc_taskallinfo info{};
    if (proc_pidinfo(pid, PROC_PIDTASKALLINFO, 0, &info, sizeof info) == int(sizeof info)) {
        out.started = double(info.pbsd.pbi_start_tvsec);
        out.memory = int64_t(info.ptinfo.pti_resident_size);
        out.threads = info.ptinfo.pti_threadnum;
        mach_timebase_info_data_t base{};
        mach_timebase_info(&base);
        if (base.denom)
            out.cpuSeconds = double(info.ptinfo.pti_total_user + info.ptinfo.pti_total_system) * base.numer / base.denom / 1e9;
        out.elevated = info.pbsd.pbi_uid == 0 ? 1 : 0;
        const passwd* pw = getpwuid(info.pbsd.pbi_uid);
        out.user = pw ? pw->pw_name : std::to_string(info.pbsd.pbi_uid);
    }
    // KERN_PROCARGS2: número de argumentos, ruta, ceros y los argumentos separados por ceros.
    int mib[3] = {CTL_KERN, KERN_PROCARGS2, pid};
    size_t size = 0;
    if (sysctl(mib, 3, nullptr, &size, nullptr, 0) != 0 || size < sizeof(int)) return;
    std::string buf(size, '\0');
    if (sysctl(mib, 3, &buf[0], &size, nullptr, 0) != 0 || size < sizeof(int)) return;
    int count = 0;
    std::memcpy(&count, buf.data(), sizeof count);
    size_t at = buf.find('\0', sizeof count);
    at = at == std::string::npos ? at : buf.find_first_not_of('\0', at);
    for (int i = 0; i < count && at < size; ++i) {
        const std::string arg = buf.c_str() + at;
        out.commandLine += (i ? " " : "") + arg;
        at += arg.size() + 1;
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

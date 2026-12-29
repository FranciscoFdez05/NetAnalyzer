// Windows: sesión ETW en tiempo real del proveedor Microsoft-Windows-Kernel-Network.
#include "core/traffic.h"

#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>

#include <thread>

namespace {

constexpr wchar_t kSessionName[] = L"NetAnalyzer-Traffic";
constexpr GUID kKernelNetwork = {0x7dd42a49, 0x5329, 0x4832, {0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88}};
constexpr ULONGLONG kIpv4AndIpv6 = 0x10 | 0x20;

// EVENT_TRACE_PROPERTIES con sitio detrás para el nombre de la sesión, como exige la API.
struct Props {
    EVENT_TRACE_PROPERTIES p{};
    wchar_t name[64]{};
    Props() {
        p.Wnode.BufferSize = sizeof(Props);
        p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p.Wnode.ClientContext = 1;
        p.BufferSize = 64;  // KB
        p.MinimumBuffers = 8;
        p.MaximumBuffers = 64;
        p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        p.FlushTimer = 1;  // segundos
        p.LoggerNameOffset = offsetof(Props, name);
    }
};

void WINAPI onEvent(EVENT_RECORD* r) {
    TrafficDelta d;
    if (parseTrafficEvent(r->EventHeader.EventDescriptor.Id, static_cast<const uint8_t*>(r->UserData),
                          r->UserDataLength, d))
        static_cast<TrafficMonitor*>(r->UserContext)->add(d);
}

std::string winError(const char* what, ULONG code) {
    if (code == ERROR_ACCESS_DENIED) return "hace falta ejecutar como administrador";
    return std::string(what) + " falló (error " + std::to_string(code) + ")";
}

}  // namespace

struct TrafficMonitor::Session {
    HANDLE mutex = nullptr;
    TRACEHANDLE session = 0;
    TRACEHANDLE trace = INVALID_PROCESSTRACE_HANDLE;
    std::thread thread;

    ~Session() {
        if (session) {
            Props props;
            ControlTraceW(session, nullptr, &props.p, EVENT_TRACE_CONTROL_STOP);
        }
        if (trace != INVALID_PROCESSTRACE_HANDLE) CloseTrace(trace);
        if (thread.joinable()) thread.join();
        if (mutex) CloseHandle(mutex);
    }
};

TrafficMonitor::TrafficMonitor() = default;
TrafficMonitor::~TrafficMonitor() { stop(); }
bool TrafficMonitor::supported() { return true; }

bool TrafficMonitor::start(std::string& err) {
    if (running_) return true;
    stop();
    auto s = std::make_unique<Session>();
    // La sesión tiene nombre fijo para poder recuperar la que dejara un cierre inesperado; el mutex evita
    // quitársela a otro NetAnalyzer que siga abierto.
    s->mutex = CreateMutexW(nullptr, FALSE, L"Global\\NetAnalyzerTraffic");
    const DWORD mutexError = GetLastError();
    if (!s->mutex || mutexError == ERROR_ALREADY_EXISTS) {
        err = "otra ventana de NetAnalyzer ya lo está midiendo";
        return false;
    }
    Props props;
    ULONG r = StartTraceW(&s->session, kSessionName, &props.p);
    if (r == ERROR_ALREADY_EXISTS) {
        Props old;
        ControlTraceW(0, kSessionName, &old.p, EVENT_TRACE_CONTROL_STOP);
        props = Props();
        r = StartTraceW(&s->session, kSessionName, &props.p);
    }
    if (r != ERROR_SUCCESS) {
        s->session = 0;
        err = winError("StartTrace", r);
        return false;
    }
    r = EnableTraceEx2(s->session, &kKernelNetwork, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION,
                       kIpv4AndIpv6, 0, 0, nullptr);
    if (r != ERROR_SUCCESS) {
        err = winError("EnableTraceEx2", r);
        return false;
    }
    EVENT_TRACE_LOGFILEW log{};
    log.LoggerName = const_cast<wchar_t*>(kSessionName);
    log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    log.EventRecordCallback = onEvent;
    log.Context = this;
    s->trace = OpenTraceW(&log);
    if (s->trace == INVALID_PROCESSTRACE_HANDLE) {
        err = winError("OpenTrace", GetLastError());
        return false;
    }
    running_ = true;
    s->thread = std::thread([this, trace = s->trace]() mutable {
        ProcessTrace(&trace, 1, nullptr, nullptr);  // vuelve al parar la sesión, también si la para otro programa
        running_ = false;
    });
    session_ = std::move(s);
    return true;
}

void TrafficMonitor::stop() {
    session_.reset();
    running_ = false;
    std::lock_guard<std::mutex> lk(mutex_);
    pending_.clear();
}

// Interfaz gráfica (Dear ImGui + ImPlot). La interfaz es dueña del Tracker: los datos
// llegan del hilo recolector y se procesan aquí, así no hace falta bloquear nada.
#pragma once

#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "app/picker.h"
#include "core/capture.h"
#include "core/collector.h"
#include "core/filter.h"
#include "core/history.h"
#include "core/inspector.h"
#include "core/netcontrol.h"
#include "core/procinfo.h"
#include "core/reputation.h"
#include "core/resolver.h"
#include "core/rules.h"
#include "core/tracker.h"
#include "core/traffic.h"
#include "core/updater.h"
#include "core/virustotal.h"

struct ImFont;

// Fuentes cargadas en main.cpp. `icons`: hay glifos de iconos fusionados en normal/bold.
struct AppFonts {
    ImFont* normal = nullptr;
    ImFont* bold = nullptr;
    ImFont* big = nullptr;
    ImFont* label = nullptr;  // seminegrita pequeña (títulos de tarjetas, etiquetas)
    ImFont* mono = nullptr;   // ancho fijo (contenido y hexadecimal)
    bool icons = false;
};

class App {
public:
    struct Settings {
        float interval = 1.0f;
        bool tcp = true, udp = true;
        bool onlyEstablished = false;
        bool listening = false;    // sockets en escucha / UDP sin destino
        bool localhost = true;
        bool dns = true;
        bool hostsOnlyActive = false;
        bool groupByDomain = false;
        bool procsOnlyActive = true;
        int spanIndex = 1;         // ventana de las gráficas de actividad
        bool reputation = true;    // listas negras públicas + organización (sin API key)
        bool vtEnabled = false;    // VirusTotal (opt-in)
        char vtKey[128] = {};
        int vtPerMinute = 4;       // límites del plan gratuito
        int vtPerDay = 500;
        std::vector<Rule> rules;
        bool traffic = true;       // medir bytes (solo tiene efecto con administrador)
        bool history = false;      // guardar el historial en disco (opt-in)
        int historyDays = 30;      // cuánto se conserva
        bool newCountry = true;    // avisar si un programa habla con un país nuevo (con el historial activo)
        int historyRange = 0;      // periodo que se muestra en la pestaña
        bool updateCheck = true;   // buscar versiones nuevas al abrir y cada 24 h (nunca instala por su cuenta)
        std::string keyFile;       // registro de claves TLS elegido por el usuario
    };

    App(CollectorThread& collector, Resolver& resolver, VirusTotal& vt, Reputation& rep, ProcInfo& procInfo,
        History& history, Updater& updater);
    ~App();

    static constexpr int kTabs = 8;

    void background();         // con la ventana minimizada: acumula datos y vigila las alertas
    bool needsFrame() const;   // hay datos nuevos que dibujar
    void frame();  // dibuja la interfaz completa
    void selectTab(int tab) { pendingTab_ = tab; }
    void notifyUpdated() { toast(std::string("Actualizado a la versión ") + NETANALYZER_VERSION); }

    Settings settings;
    AppFonts fonts;
    float scale = 1.0f;
    std::function<void()> onAlert;  // aparece una IP o un ejecutable malicioso
    std::function<void(std::string& err)> onRestartElevated;
    std::function<void(std::string& err)> onInstallUpdate;

private:
    // Lo que se sabe de cada IP y proceso. Se calcula una vez y lo comparten todas las filas (cientos de
    // conexiones suelen ir a unas decenas de hosts); se descarta cuando llega información nueva.
    struct HostIntel { std::string name; VtResult vt; RepResult rep; };
    struct ProcIntel { VtResult vt; std::string path; ProcDetails d; };
    struct ConnRow { LiveConn* lc; const HostIntel* host; const ProcIntel* proc; bool ruled; };  // ruled: la marca una regla
    struct HostRow { HostStats* h; const HostIntel* info; };
    struct ProcRow { ProcStats* p; const ProcIntel* info; };
    struct EventRow { const ConnEvent* e; const std::string* host; };
    struct AlertEntry { double ts; bool malicious; std::string source, text, filter; };
    struct SortState { int col; bool asc; bool dirty = true; };

    void registerSettings();
    void settingsChanged();
    void poll();
    void rebuildViews();
    void rebuildSparks();
    void ensureEventRows();
    void ensureHostEventRows();
    const HostIntel& hostIntel(const IpAddr& ip, const std::string& ipStr);
    const ProcIntel& procIntel(int pid, const std::string& name);
    void alert(const std::string& key, bool malicious, const std::string& source, const std::string& text,
               const std::string& filter);
    // Rellenan hay_ con los datos de una fila para pasarla por un filtro o una regla.
    void fillConn(const Conn& c, const HostIntel& host, const ProcIntel& proc);
    void addTree(int pid, const ProcDetails& d);
    void fillHistory(const HistoryRow& h);
    void fillProc(const ProcStats& p, const ProcIntel& info);
    bool muted(const Rule& r, const HostStats& h, const HostIntel& info);
    bool mutedHost(const HostStats& h, const HostIntel& info);
    bool mutedRow() const;  // con hay_ ya relleno
    bool hasRules(Rule::Action a) const;
    void evalRules(const LiveConn& lc, const HostIntel& host, const ProcIntel& proc, double now, bool& ruled);
    void updateTraffic(bool updated);
    int trafficColumnFlags() const;
    void trafficCells(int first, const Bytes& b);  // tres columnas seguidas: bajada, subida y total
    // Acciones sobre la red: siempre pasan por drawActionPrompt() para confirmarlas.
    enum class Action { Close, Block, Unblock };
    void askAction(Action a, const Block& b);
    void blockMenu(const Block& b, const char* label);
    void drawActionPrompt();
    void drawBlocks();
    void askAdmin(const char* why);
    void drawAdminPrompt();
    void recordHistory(double now);
    void flushHistory();
    void checkNewCountries();
    void queryHistory();
    void rebuildHistory();  // filtra y ordena histRows_
    void editRule(int index, const Rule& r);  // index -1: nueva
    std::string connText(const Conn& c);
    void copySelectedConn();
    bool passConn(const Conn& c) const;
    void setFilter(const std::string& text);
    void parseFilter();
    void toast(const std::string& msg, bool error = false);
    void requestKill(int pid, const std::string& name);
    void exportCsv();
    double viewNow() const;
    bool vtActive() const { return settings.vtEnabled && settings.vtKey[0]; }
    // Flags para columnas de funciones opcionales: ocultas del todo mientras estén desactivadas.
    int vtColumnFlags() const;
    int repColumnFlags() const;
    int orgColumnFlags() const;  // organización/país: los da la reputación o VirusTotal

    bool beginTab(const char* label, int index);

    void drawToolbar();
    void drawCards();
    void drawConnections();
    void drawHosts();
    void drawHostBars();
    void drawHostDetail();
    void drawProcesses();
    void drawActivity();
    void drawRules();
    void drawHistory();
    void drawPicker();
    void showProgram(int pid, const std::string& name);
    void drawFiltersButton();
    void drawRuleEditor();
    void drawEventsTable(const char* id, const std::vector<EventRow>& rows, bool compact);
    void drawStatusBar();
    void drawModals();
    void connMenu(const Conn& c, const std::string& host, const ProcIntel& proc);
    void ipIntelMenu(const std::string& ip);
    void muteMenu(const std::string& ip, const HostIntel& info);
    void vtProcMenu(int pid, const std::string& name, const VtResult& vt, const std::string& path);
    const std::string& exePath(int pid, const std::string& name);
    void drawVtSettings();
    void drawLicenses();
    void pollUpdates(double now);
    void drawUpdates();
    // ---- contenido de las conexiones y ficha de proceso (content.cpp)
    struct TextLine { std::string text; int color; };  // color: índice de kLineColors
    struct TextView {
        std::vector<TextLine> lines;
        bool cut = false;  // hay más de lo que se muestra
    };
    struct CardJob;
    void initContent();
    bool contentChanged() const;
    void refreshFlows();
    void matchOwners();
    void showContent(const Conn& c);
    void selectFlow(uint64_t id);
    void toggleCapture();
    void drawContent();
    void drawFlowTable();
    void drawFlowDetail();
    void drawFlowSummary(const Analysis* a);
    void drawHttp(const Analysis& a);
    void drawTextView(const char* id, const TextView& v);
    void drawKeys();
    void askLaunch(const std::string& exe);
    void removeOwnKeys();
    void openProcCard(int pid, const std::string& name);
    void drawProcCard();
    void saveBytes(const char* what, const char* ext, const std::string& data);
    static bool canLogKeys(const std::string& path);
    bool licensesRequested_ = false;
    void applyVtSettings();

    void sortConns();
    void sortHosts();
    void sortProcs();

    Inspector inspector_;
    Capture capture_{inspector_.flows};
    std::vector<FlowInfo> flowList_;     // lo que pasa el filtro, ya ordenado
    uint64_t lastFlowGen_ = 0, lastAnalysisGen_ = 0;
    double flowsRead_ = 0;
    std::string flowFilter_;
    SortState flowSort_{0, false};
    uint64_t selFlow_ = 0;
    Conn contentConn_;  // conexión de la que se pidieron los detalles
    bool hasContentConn_ = false;
    std::shared_ptr<const Analysis> analysis_;
    size_t selHttp_ = 0;
    TextView textView_, hexView_, httpView_;
    bool textReady_ = false, hexReady_ = false;
    size_t httpReady_ = size_t(-1);
    bool pickHttp_ = false;  // al elegir una conversación con HTTP se abre esa vista
    bool keysRequested_ = false;
    bool ownKeyFile_ = false;  // este NetAnalyzer creó el registro de claves: lo borra al salir
    char keyPath_[1024] = {0}, launchExe_[1024] = {0}, launchArgs_[512] = {0};
    std::vector<char> keyText_;
    int cardPid_ = -1;
    std::string cardName_;
    bool cardOpen_ = false, cardFocus_ = false;
    double cardAsked_ = 0;
    std::shared_ptr<CardJob> cardJob_;
    ProcExtra card_;
    bool cardReady_ = false;
    double cardCpu_ = -1, cardCpuAt_ = 0, cardCpuPct_ = -1;

    CollectorThread& collector_;
    Resolver& resolver_;
    VirusTotal& vt_;
    Reputation& rep_;
    ProcInfo& procInfo_;
    History& history_;
    Updater& updater_;
    uint64_t lastUpdateGen_ = 0;
    double updateAsked_ = -1e9;  // última búsqueda automática
    std::string updateSeen_;     // versión de la que ya se avisó
    bool updatesRequested_ = false;
    Tracker tracker_;
    uint64_t lastVtGen_ = 0, lastRepGen_ = 0, lastProcGen_ = 0;
    int vtAlerts_ = 0, vtMalicious_ = 0, ruleHits_ = 0;  // sin contar lo silenciado
    bool vtSettingsRequested_ = false;
    bool vtShowKey_ = false;

    char filter_[256] = {0};
    Filter query_;
    FilterRow hay_;  // reutilizado entre filas

    std::unordered_map<IpAddr, HostIntel, IpAddrHash> hostIntel_;
    std::map<std::pair<int, std::string>, ProcIntel> procIntel_;
    bool intelStale_ = true;
    double intelBuilt_ = 0;
    std::unordered_set<std::string> alerted_;  // de lo que ya se avisó
    static constexpr size_t kMaxAlertLog = 500, kMaxAlerted = 20000;
    std::deque<AlertEntry> alertLog_;  // las más recientes, delante

    Blocker blocker_;
    uint64_t lastBlockGen_ = 0;
    double blocksRead_ = -1e9;
    Action action_ = Action::Close;
    Block actionBlock_;
    Conn actionConn_;
    bool actionRequested_ = false;

    TrafficMonitor traffic_;
    double trafficTried_ = -1e9;
    std::string trafficError_;
    std::string adminWhy_;
    bool adminRequested_ = false;
    const bool elevated_ = isElevated();

    // Historial: lo acumulado desde la última escritura y lo que muestra la pestaña
    struct HistPending { double first = 0, last = 0; int64_t count = 0, in = 0, out = 0; };
    using HistKey = std::tuple<int, std::string, IpAddr, uint16_t, Proto>;  // PID, proceso, IP, puerto
    std::map<HistKey, HistPending> histPending_;
    double histFlushed_ = 0, histQueried_ = 0;
    uint64_t lastHistGen_ = 0;
    std::vector<HistoryRow> histData_;
    std::vector<const HistoryRow*> histRows_;
    bool histTruncated_ = false, histLoaded_ = false, histStale_ = true, histClearRequested_ = false, histHasBytes_ = false;
    SortState histSort_;

    // Editor de reglas
    int ruleIndex_ = -1;
    Rule ruleEdit_;
    char ruleName_[128] = {0}, ruleText_[256] = {0};
    bool ruleRequested_ = false;

    // Ruta del ejecutable por PID (con el nombre, por si el PID se reutiliza): abrir el proceso
    // en cada refresco sería caro.
    std::unordered_map<int, std::pair<std::string, std::string>> pathCache_;
    std::vector<ConnRow> connRows_;
    std::vector<HostRow> hostRows_;
    std::vector<ProcRow> procRows_;
    std::vector<EventRow> eventRows_, hostEventRows_;  // solo se calculan si se ven (ensure*)
    bool eventRowsReady_ = false, hostEventRowsReady_ = false;
    SortState connSort_, hostSort_, procSort_;

    // series para las gráficas
    Series series_;
    double seriesTs_ = -1;  // muestreo y ventana con los que se calculó series_
    int seriesSpan_ = -1;
    std::vector<float> sparkTcp_, sparkUdp_, sparkNew_;
    std::vector<std::string> barLabels_;
    std::vector<double> barValues_;
    std::vector<IpAddr> barHosts_;  // vacío si se agrupa por dominio

    bool dirty_ = true;
    bool firstFrame_ = true;
    uint64_t lastNameGen_ = 0;
    double lastNameRebuild_ = 0;
    double lastPollTs_ = 0;
    double lastPollMs_ = 0;
    size_t lastSockets_ = 0;
    std::string lastError_;

    IpAddr selHost_;
    bool hasSelHost_ = false;
    IpAddr detailHost_;  // host del panel de detalle: el seleccionado o, si no hay, el más activo
    bool hasDetail_ = false;
    ConnKey selConn_{};
    bool hasSelConn_ = false;
    int currentTab_ = 0;
    int pendingTab_ = -1;
    bool focusFilter_ = false;
    WindowPicker picker_;

    int killPid_ = -1;
    std::string killName_;
    bool killRequested_ = false;

    std::string toast_;
    bool toastError_ = false;
    double toastUntil_ = 0;
};

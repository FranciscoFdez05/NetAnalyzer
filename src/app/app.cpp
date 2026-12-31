#include "app/app.h"
#include "app/ui.h"

#include <algorithm>
#include <cfloat>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>

#include "licenses.h"
#include "imgui.h"
#include "imgui_internal.h"
#include "implot.h"

namespace {

const ImU32 kRowNew = IM_COL32(63, 185, 120, 26);
const ImU32 kRowClosed = IM_COL32(240, 95, 95, 26);

// Iconos de Segoe Fluent Icons / MDL2 Assets (solo se usan si la fuente está disponible).
#define ICON_PAUSE "\xEE\x9D\xA9"
#define ICON_PLAY "\xEE\x9D\xA8"
#define ICON_REFRESH "\xEE\x9C\xAC"
#define ICON_SEARCH "\xEE\x9C\xA1"
#define ICON_SHIELD "\xEE\xA8\x98"
#define ICON_RESET "\xEE\x9D\xB7"
#define ICON_EXPORT "\xEE\xA2\x96"

const double kSpans[] = {60, 300, 900, 3600};
const char* kSpanNames[] = {"1 min", "5 min", "15 min", "1 hora"};

// Minigráfica de área dibujada a mano (más ligera que un ImPlot por tarjeta).
void drawSpark(ImDrawList* dl, ImVec2 a, ImVec2 b, const std::vector<float>& v, const ImVec4& col) {
    const int n = int(v.size());
    if (n < 2 || b.x <= a.x || b.y <= a.y) return;
    // Escala entre el mínimo y el máximo de la ventana: así se aprecian las variaciones
    // aunque el valor sea alto y estable (con un margen mínimo para no exagerar el ruido).
    float lo = v[0], hi = v[0];
    for (float x : v) {
        lo = std::min(lo, x);
        hi = std::max(hi, x);
    }
    const float range = std::max(hi - lo, std::max(4.0f, hi * 0.08f));
    lo = std::max(0.0f, hi - range * 1.25f);
    const float span = hi * 1.05f - lo;
    const float dx = (b.x - a.x) / float(n - 1);
    std::vector<ImVec2> pts(static_cast<size_t>(n));
    for (int i = 0; i < n; ++i)
        pts[size_t(i)] = ImVec2(a.x + dx * i, b.y - (b.y - a.y) * (v[size_t(i)] - lo) / std::max(span, 1.0f));
    const ImDrawListFlags saved = dl->Flags;
    dl->Flags &= ~ImDrawListFlags_AntiAliasedFill;  // sin costuras entre los trapecios del relleno
    const ImU32 fill = ImGui::GetColorU32(withAlpha(col, 0.12f));
    for (int i = 0; i + 1 < n; ++i)
        dl->AddQuadFilled(pts[size_t(i)], pts[size_t(i + 1)], ImVec2(pts[size_t(i + 1)].x, b.y),
                          ImVec2(pts[size_t(i)].x, b.y), fill);
    dl->Flags = saved;
    dl->AddPolyline(pts.data(), n, ImGui::GetColorU32(withAlpha(col, 0.9f)), ImDrawFlags_None, 1.5f * gScale);
}

ImVec4 statusColor(const char* st) {
    if (!std::strcmp(st, "ESTABLISHED")) return kGreen;
    if (!std::strcmp(st, "LISTEN")) return kAccent;
    if (!std::strcmp(st, "SYN_SENT") || !std::strcmp(st, "SYN_RECV")) return kUdp;
    return kMuted;
}

// Estado TCP como punto de color + texto (los estados de cierre, atenuados).
void statusCell(const char* st) {
    if (!*st) return;
    const ImVec4 col = statusColor(st);
    const bool live = col.x != kMuted.x || col.y != kMuted.y || col.z != kMuted.z;
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float r = 3.5f * gScale;
    ImGui::GetWindowDrawList()->AddCircleFilled(ImVec2(p.x + r, p.y + ImGui::GetTextLineHeight() * 0.5f + 0.5f), r,
                                                ImGui::GetColorU32(col));
    ImGui::SetCursorScreenPos(ImVec2(p.x + r * 2 + 7 * gScale, p.y));
    ImGui::TextColored(live ? kText : kMuted, "%s", st);
}

std::string csvField(const std::string& s) {
    if (s.find_first_of(",\"\n;") == std::string::npos) return s;
    std::string out = "\"";
    for (char c : s) {
        if (c == '"') out += '"';
        out += c;
    }
    return out + "\"";
}

std::string joinServices(const ProcDetails& d) {
    std::string out;
    for (const std::string& s : d.services) out += (out.empty() ? "" : " ") + s;
    return out;
}

// El cortafuegos trata "::ffff:1.2.3.4" como lo que es: tráfico IPv4.
Block ipBlock(const IpAddr& ip) {
    return {false, ip.isV4Mapped() ? IpAddr::fromV4(ip.b.data() + 12).str() : ip.str()};
}

std::string pidText(int pid) { return pid >= 0 ? std::to_string(pid) : std::string(); }

std::string eventDetail(const ConnEvent& e) {
    if (e.open) {
        if (!e.c.hasRemote()) return "";
        if (e.interval >= 0) return "intervalo " + fmtDuration(e.interval);
        return e.burst ? "simultánea" : "primera conexión";
    }
    return std::string("duró ") + (e.baseline ? ">= " : "") + fmtDuration(e.duration);
}

// ---- VirusTotal
const ImU32 kRowMalicious = IM_COL32(220, 40, 90, 52);
const ImU32 kRowSuspicious = IM_COL32(245, 150, 60, 30);
const ImU32 kRowRule = IM_COL32(158, 133, 250, 40);

ImVec4 vtColor(const VtResult& r) {
    switch (r.severity()) {
        case 2: return kVtBad;
        case 1: return kVtWarn;
        case 0: return kGreen;
        default: return kMuted;
    }
}

// Celda "3/72" coloreada, con el desglose en el tooltip.
void vtCell(const VtResult& r, bool rightAlign = false) {
    const std::string label = r.label();
    if (label.empty()) return;
    ImGui::PushStyleColor(ImGuiCol_Text, vtColor(r));
    if (rightAlign) textRight(label);
    else ImGui::TextUnformatted(label.c_str());
    ImGui::PopStyleColor();
    if (!ImGui::IsItemHovered(ImGuiHoveredFlags_DelayShort) || !ImGui::BeginTooltip()) return;
    switch (r.st) {
        case VtResult::St::Done:
            ImGui::TextColored(vtColor(r), "VirusTotal: %s", r.verdict());
            ImGui::Text("Maliciosos: %d   Sospechosos: %d", r.malicious, r.suspicious);
            ImGui::Text("Inofensivos: %d   Sin detección: %d", r.harmless, r.undetected);
            if (!r.owner.empty()) ImGui::Text("%s", r.owner.c_str());
            if (!r.country.empty()) ImGui::Text("País: %s", r.country.c_str());
            ImGui::TextDisabled("Consultado: %s", fmtClock(r.ts).c_str());
            break;
        case VtResult::St::NotFound:
            ImGui::TextUnformatted("VirusTotal nunca ha analizado este ejecutable.");
            ImGui::TextDisabled("No es necesariamente malo, pero tampoco está verificado.");
            break;
        case VtResult::St::NoAccess:
            ImGui::TextUnformatted("No se pudo leer el ejecutable para calcular su hash");
            ImGui::TextDisabled("(proceso protegido o de otro usuario: prueba con permisos de administrador).");
            break;
        case VtResult::St::Queued: ImGui::TextUnformatted("Pendiente de consultar (límite de peticiones por minuto)."); break;
        case VtResult::St::Error: ImGui::TextUnformatted("Falló la consulta; se reintentará en unos minutos."); break;
        default: break;
    }
    if (!r.path.empty()) ImGui::TextDisabled("%s", r.path.c_str());
    if (!r.sha256.empty()) ImGui::TextDisabled("SHA-256 %s", r.sha256.c_str());
    ImGui::EndTooltip();
}

// ---- Reputación (listas negras públicas + organización)
ImVec4 repColor(const RepResult& r) {
    switch (r.severity) {
        case 2: return kVtBad;
        case 1: return kVtWarn;
        case 0: return ImVec4(0.42f, 0.60f, 0.50f, 1.0f);  // verde apagado: "sin reportes" no es "seguro"
        default: return kMuted;
    }
}

void repCell(const RepResult& r) {
    const std::string label = r.label();
    if (label.empty()) return;
    ImGui::TextColored(repColor(r), "%s", label.c_str());
    if (!ImGui::IsItemHovered(ImGuiHoveredFlags_DelayShort) || !ImGui::BeginTooltip()) return;
    if (!r.listsReady) {
        ImGui::TextUnformatted("Descargando las listas negras públicas...");
    } else if (r.severity > 0) {
        ImGui::TextColored(repColor(r), "Aparece en: %s", r.lists.c_str());
        if (r.severity == 2) ImGui::TextUnformatted("Listas de alta confianza: botnets, redes criminales o 3+ listas a la vez.");
        else if (r.tor && r.lists == "Tor") ImGui::TextUnformatted("Nodo de salida de la red Tor (anonimato).");
        else ImGui::TextUnformatted("Reportada por atacar o escanear otros equipos; puede ser un falso positivo.");
    } else {
        ImGui::TextUnformatted("No aparece en ninguna lista negra pública.");
        ImGui::TextDisabled("Eso no garantiza que sea segura; mira también la organización.");
    }
    if (!r.org.empty()) ImGui::Text("AS%s  %s", r.asn.c_str(), r.org.c_str());
    if (!r.country.empty()) ImGui::Text("País: %s", r.country.c_str());
    ImGui::EndTooltip();
}

// ---- Firma digital, servicios y proceso padre
void signCell(const Signature& g) {
    const std::string label = g.label();
    if (label.empty()) return;
    const bool warn = g.st == Signature::St::Unsigned, bad = g.st == Signature::St::Invalid;
    ImGui::TextColored(bad ? kVtBad : warn ? kVtWarn : g.st == Signature::St::Signed ? kText : kMuted, "%s", label.c_str());
    if (!ImGui::IsItemHovered(ImGuiHoveredFlags_DelayShort) || !ImGui::BeginTooltip()) return;
    switch (g.st) {
        case Signature::St::Signed:
            ImGui::Text("Firma digital válida de %s", g.publisher.empty() ? "un editor de confianza" : g.publisher.c_str());
            ImGui::TextDisabled("Se comprueba en tu equipo; no se consulta si el certificado fue revocado.");
            break;
        case Signature::St::Unsigned:
            ImGui::TextUnformatted("El ejecutable no lleva firma digital: no se puede saber quién lo hizo.");
            ImGui::TextDisabled("Es normal en software libre y programas propios; fíjate en la ruta y el proceso padre.");
            break;
        case Signature::St::Invalid:
            ImGui::TextUnformatted("Está firmado, pero Windows no acepta la firma:");
            ImGui::TextUnformatted(g.detail.c_str());
            if (!g.publisher.empty()) ImGui::TextDisabled("Firmante declarado: %s", g.publisher.c_str());
            break;
        case Signature::St::NoAccess: ImGui::TextUnformatted(g.detail.c_str()); break;
        default: ImGui::TextUnformatted("Comprobando la firma..."); break;
    }
    ImGui::EndTooltip();
}

// Primero lo que merece atención: firma no válida, sin firmar y luego por editor.
int cmpSign(const Signature& a, const Signature& b) {
    auto rank = [](const Signature& g) {
        switch (g.st) {
            case Signature::St::Invalid: return 0;
            case Signature::St::Unsigned: return 1;
            case Signature::St::Signed: return 2;
            default: return 3;
        }
    };
    const int c = cmp3(rank(a), rank(b));
    return c ? c : cmpStrI(a.publisher, b.publisher);
}

void parentCell(const ProcDetails& d) {
    textMuted(d.parentLabel().c_str());
    if (d.ppid > 0 && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayShort))
        ImGui::SetTooltip("PID %d%s", d.ppid, d.parent.empty() ? ": ya no está en ejecución" : "");
}

// Servicios de Windows que alberga el proceso, a continuación de su nombre (svchost.exe).
void servicesSuffix(const ProcDetails& d) {
    if (d.services.empty()) return;
    ImGui::SameLine(0, 6 * gScale);
    ImGui::TextColored(kLink, "%s", d.servicesLabel().c_str());
    if (!ImGui::IsItemHovered(ImGuiHoveredFlags_DelayShort) || !ImGui::BeginTooltip()) return;
    ImGui::TextDisabled("Servicios de Windows en este proceso:");
    for (size_t i = 0; i < d.services.size(); ++i)
        ImGui::Text("%s  (%s)", d.serviceNames[i].c_str(), d.services[i].c_str());
    ImGui::EndTooltip();
}

// ---- Conexiones periódicas
std::string beaconText(const Beacon& b) {
    return b.score < 0 ? std::string() : fmtDuration(b.period) + "  \xC2\xB7  " + std::to_string(b.score) + " %";
}

void beaconCell(const Beacon& b) {
    if (b.score < 0) return;
    ImGui::PushStyleColor(ImGuiCol_Text, b.periodic() ? kVtWarn : kMuted);
    textRight(b.periodic() ? beaconText(b) : std::to_string(b.score) + " %");
    ImGui::PopStyleColor();
    if (!ImGui::IsItemHovered(ImGuiHoveredFlags_DelayShort)) return;
    if (b.periodic())
        ImGui::SetTooltip("Conexiones periódicas: una cada %s, con una regularidad del %d %%.\n"
                          "Lo hace el malware que consulta a su servidor de control, pero también la telemetría,\n"
                          "los actualizadores y el correo: mira el proceso, su firma y la organización.",
                          fmtDuration(b.period).c_str(), b.score);
    else
        ImGui::SetTooltip("Los intervalos entre conexiones no son regulares.");
}

// ---- persistencia de ajustes en el .ini de ImGui
void* settingsOpen(ImGuiContext*, ImGuiSettingsHandler* h, const char* name) {
    return std::strcmp(name, "Settings") == 0 ? h->UserData : nullptr;
}

void settingsReadLine(ImGuiContext*, ImGuiSettingsHandler*, void* entry, const char* line) {
    auto* s = static_cast<App::Settings*>(entry);
    float f;
    int i;
    if (std::sscanf(line, "Interval=%f", &f) == 1) s->interval = std::clamp(f, 0.25f, 10.0f);
    else if (std::sscanf(line, "Tcp=%d", &i) == 1) s->tcp = i != 0;
    else if (std::sscanf(line, "Udp=%d", &i) == 1) s->udp = i != 0;
    else if (std::sscanf(line, "OnlyEstablished=%d", &i) == 1) s->onlyEstablished = i != 0;
    else if (std::sscanf(line, "Listening=%d", &i) == 1) s->listening = i != 0;
    else if (std::sscanf(line, "Localhost=%d", &i) == 1) s->localhost = i != 0;
    else if (std::sscanf(line, "Dns=%d", &i) == 1) s->dns = i != 0;
    else if (std::sscanf(line, "HostsOnlyActive=%d", &i) == 1) s->hostsOnlyActive = i != 0;
    else if (std::sscanf(line, "GroupByDomain=%d", &i) == 1) s->groupByDomain = i != 0;
    else if (std::sscanf(line, "ProcsOnlyActive=%d", &i) == 1) s->procsOnlyActive = i != 0;
    else if (std::sscanf(line, "Span=%d", &i) == 1) s->spanIndex = std::clamp(i, 0, 3);
    else if (std::sscanf(line, "Reputation=%d", &i) == 1) s->reputation = i != 0;
    else if (std::sscanf(line, "VtEnabled=%d", &i) == 1) s->vtEnabled = i != 0;
    else if (std::sscanf(line, "VtPerMinute=%d", &i) == 1) s->vtPerMinute = std::clamp(i, 1, 10000);
    else if (std::sscanf(line, "VtPerDay=%d", &i) == 1) s->vtPerDay = std::clamp(i, 1, 10000000);
    else if (std::strncmp(line, "VtKey=", 6) == 0) std::snprintf(s->vtKey, sizeof s->vtKey, "%s", line + 6);
    else if (std::sscanf(line, "Traffic=%d", &i) == 1) s->traffic = i != 0;
    else if (std::sscanf(line, "History=%d", &i) == 1) s->history = i != 0;
    else if (std::sscanf(line, "HistoryDays=%d", &i) == 1) s->historyDays = std::clamp(i, 1, 3650);
    else if (std::sscanf(line, "NewCountry=%d", &i) == 1) s->newCountry = i != 0;
    else if (std::sscanf(line, "HistoryRange=%d", &i) == 1) s->historyRange = std::clamp(i, 0, 3);
    else if (std::sscanf(line, "UpdateCheck=%d", &i) == 1) s->updateCheck = i != 0;
    else if (std::strncmp(line, "KeyLogFile=", 11) == 0) s->keyFile = line + 11;
    else if (Rule rule; std::strncmp(line, "Rule=", 5) == 0 && Rule::parse(line + 5, rule)) s->rules.push_back(std::move(rule));
}

void settingsWriteAll(ImGuiContext*, ImGuiSettingsHandler* h, ImGuiTextBuffer* buf) {
    const auto* s = static_cast<const App::Settings*>(h->UserData);
    buf->appendf("[NetAnalyzer][Settings]\n");
    buf->appendf("Interval=%.2f\nTcp=%d\nUdp=%d\nOnlyEstablished=%d\nListening=%d\nLocalhost=%d\n", s->interval,
                 s->tcp, s->udp, s->onlyEstablished, s->listening, s->localhost);
    buf->appendf("Dns=%d\nHostsOnlyActive=%d\nGroupByDomain=%d\nProcsOnlyActive=%d\nSpan=%d\n", s->dns,
                 s->hostsOnlyActive, s->groupByDomain, s->procsOnlyActive, s->spanIndex);
    buf->appendf("Reputation=%d\nVtEnabled=%d\nVtPerMinute=%d\nVtPerDay=%d\nVtKey=%s\n", s->reputation,
                 s->vtEnabled, s->vtPerMinute, s->vtPerDay, s->vtKey);
    buf->appendf("Traffic=%d\nHistory=%d\nHistoryDays=%d\nNewCountry=%d\nHistoryRange=%d\n", s->traffic, s->history, s->historyDays,
                 s->newCountry, s->historyRange);
    buf->appendf("UpdateCheck=%d\n", s->updateCheck);
    if (!s->keyFile.empty()) buf->appendf("KeyLogFile=%s\n", s->keyFile.c_str());
    for (const Rule& rule : s->rules) buf->appendf("Rule=%s\n", rule.serialize().c_str());
    buf->append("\n");
}

enum ConnCol { CC_Proto, CC_Proc, CC_Pid, CC_Local, CC_Remote, CC_Port, CC_Service, CC_Host, CC_State, CC_Scope,
               CC_Rep, CC_VtIp, CC_VtProc, CC_Duration, CC_Since, CC_Down, CC_Up, CC_Bytes, CC_Signer, CC_Parent, CC_Path,
               CC_Count };
// El orden del enum es el orden de las columnas (TableSetColumnIndex): los intervalos, al final.
enum HostCol { HC_Ip, HC_Host, HC_Scope, HC_Rep, HC_Vt, HC_Owner, HC_Country, HC_Total, HC_Active, HC_Rate, HC_Down, HC_Up, HC_Bytes, HC_Beacon, HC_Procs,
               HC_Ports, HC_First, HC_LastSeen, HC_Avg, HC_Last, HC_Min, HC_Count };

enum ProcCol { PC_Name, PC_Pid, PC_Signer, PC_Parent, PC_Vt, PC_Down, PC_Up, PC_Bytes, PC_Tcp, PC_Udp, PC_Listen, PC_Total, PC_Hosts, PC_Last, PC_Path,
               PC_Count };

enum HistCol { YC_Last, YC_First, YC_Proc, YC_Ip, YC_Port, YC_Host, YC_Org, YC_Country, YC_Total, YC_In, YC_Out, YC_Path, YC_Count };

}  // namespace

App::App(CollectorThread& collector, Resolver& resolver, VirusTotal& vt, Reputation& rep, ProcInfo& procInfo, History& history,
         Updater& updater)
    : collector_(collector), resolver_(resolver), vt_(vt), rep_(rep), procInfo_(procInfo), history_(history),
      updater_(updater) {
    histSort_ = {YC_Last, false};
    connSort_ = {CC_Since, false};
    hostSort_ = {HC_Total, false};
    procSort_ = {PC_Total, false};
    registerSettings();
}

App::~App() {
    flushHistory();
    capture_.stop();
    if (ownKeyFile_) removeOwnKeys();
}

void App::registerSettings() {
    ImGuiSettingsHandler h;
    h.TypeName = "NetAnalyzer";
    h.TypeHash = ImHashStr("NetAnalyzer");
    h.ReadOpenFn = settingsOpen;
    h.ReadLineFn = settingsReadLine;
    h.WriteAllFn = settingsWriteAll;
    h.UserData = &settings;
    ImGui::AddSettingsHandler(&h);
}

void App::settingsChanged() {
    ImGui::MarkIniSettingsDirty();
    dirty_ = true;
}

int App::vtColumnFlags() const { return vtActive() ? ImGuiTableColumnFlags_None : ImGuiTableColumnFlags_Disabled; }
int App::repColumnFlags() const {
    return settings.reputation ? ImGuiTableColumnFlags_None : ImGuiTableColumnFlags_Disabled;
}
int App::orgColumnFlags() const {
    return settings.reputation || vtActive() ? ImGuiTableColumnFlags_None : ImGuiTableColumnFlags_Disabled;
}

double App::viewNow() const { return collector_.paused() && lastPollTs_ > 0 ? lastPollTs_ : nowSeconds(); }

// ------------------------------------------------------------------ datos

void App::poll() {
    Snapshot snap;
    bool updated = false;
    while (collector_.take(snap)) {
        lastPollMs_ = snap.ms;
        lastSockets_ = snap.conns.size();
        lastError_ = snap.error;
        if (snap.error.empty()) {
            tracker_.update(snap.conns, snap.ts);
            if (settings.history) recordHistory(snap.ts);
            lastPollTs_ = snap.ts;
            updated = true;
        }
    }
    updateTraffic(updated);
    if (updated) {
        rebuildSparks();
        dirty_ = true;
    }
    const uint64_t gen = resolver_.generation();
    const double t = nowSeconds();
    pollUpdates(t);
    if (std::fabs(t - histFlushed_) > 10) flushHistory();
    if (const uint64_t blockGen = blocker_.generation(); blockGen != lastBlockGen_) {
        lastBlockGen_ = blockGen;
        for (const Blocker::Message& m : blocker_.takeMessages()) toast(m.text, m.error);
        dirty_ = true;
    }
    if (const uint64_t histGen = history_.generation(); histGen != lastHistGen_) {
        lastHistGen_ = histGen;
        checkNewCountries();
        if (history_.takeResult(histData_, histTruncated_)) histStale_ = histLoaded_ = true;
        dirty_ = true;
    }
    const uint64_t vtGen = vt_.generation();
    const uint64_t repGen = rep_.generation();
    const uint64_t procGen = procInfo_.generation();
    if ((gen != lastNameGen_ || vtGen != lastVtGen_ || repGen != lastRepGen_ || procGen != lastProcGen_) &&
        t - lastNameRebuild_ > 0.5) {
        lastNameGen_ = gen;  // nombres, veredictos u organizaciones nuevas
        lastVtGen_ = vtGen;
        lastRepGen_ = repGen;
        lastProcGen_ = procGen;
        lastNameRebuild_ = t;
        intelStale_ = true;
        dirty_ = true;
    }
}

bool App::needsFrame() const {
    return dirty_ || collector_.hasPending() || history_.generation() != lastHistGen_ ||
           blocker_.generation() != lastBlockGen_ || updater_.generation() != lastUpdateGen_ || contentChanged() ||
           ((resolver_.generation() != lastNameGen_ || vt_.generation() != lastVtGen_ ||
             rep_.generation() != lastRepGen_ || procInfo_.generation() != lastProcGen_) &&
            nowSeconds() - lastNameRebuild_ > 0.5);
}

// ---- tráfico
void App::updateTraffic(bool updated) {
    if (firstFrame_) return;
    if (!settings.traffic || !elevated_ || !TrafficMonitor::supported()) {
        if (traffic_.running()) traffic_.stop();
        return;
    }
    if (!traffic_.running()) {
        // Se reintenta: al reiniciar como administrador la copia anterior tarda un instante en cerrarse.
        const double t = nowSeconds();
        if (std::fabs(t - trafficTried_) < 5) return;
        trafficTried_ = t;
        trafficError_.clear();
        if (!traffic_.start(trafficError_)) return;
    }
    if (updated) tracker_.applyTraffic(traffic_.take(), lastPollTs_);
}

int App::trafficColumnFlags() const {
    return traffic_.running() ? ImGuiTableColumnFlags_PreferSortDescending
                              : ImGuiTableColumnFlags_PreferSortDescending | ImGuiTableColumnFlags_Disabled;
}

void App::trafficCells(int first, const Bytes& b) {
    auto cell = [](double v, const char* suffix, const ImVec4& col) {
        if (v <= 0) return;
        ImGui::PushStyleColor(ImGuiCol_Text, col);
        textRight(fmtBytes(v) + suffix);
        ImGui::PopStyleColor();
    };
    if (ImGui::TableSetColumnIndex(first)) cell(b.rateIn, "/s", kGreen);
    if (ImGui::TableSetColumnIndex(first + 1)) cell(b.rateOut, "/s", kUdp);
    if (ImGui::TableSetColumnIndex(first + 2)) {
        cell(double(b.total()), "", kText);
        if (b.total() && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayShort))
            ImGui::SetTooltip("Recibido %s, enviado %s\ndesde que se mide", fmtBytes(double(b.in)).c_str(),
                              fmtBytes(double(b.out)).c_str());
    }
}

void App::askAdmin(const char* why) {
    adminWhy_ = why;
    adminRequested_ = true;
}

void App::drawAdminPrompt() {
    if (adminRequested_) {
        ImGui::OpenPopup("Hace falta administrador");
        adminRequested_ = false;
    }
    if (!ImGui::BeginPopupModal("Hace falta administrador", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) return;
    ImGui::TextUnformatted(adminWhy_.c_str());
    textMuted("NetAnalyzer se cerrará y se abrirá de nuevo; las estadísticas de esta sesión se pierden.");
    ImGui::Spacing();
    if (ImGui::Button("Reiniciar como administrador", ImVec2(240 * scale, 0))) {
        std::string err;
        if (onRestartElevated) onRestartElevated(err);
        if (!err.empty()) toast("No se reinició: " + err, true);
        ImGui::CloseCurrentPopup();
    }
    ImGui::SameLine();
    if (ImGui::Button("Cancelar", ImVec2(120 * scale, 0)) || ImGui::IsKeyPressed(ImGuiKey_Escape))
        ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

// ---- cerrar y bloquear
void App::askAction(Action a, const Block& b) {
    if (!elevated_) {
        askAdmin(a == Action::Close ? "Windows solo deja cerrar conexiones a un administrador."
                                    : "Windows solo deja cambiar el cortafuegos a un administrador.");
        return;
    }
    action_ = a;
    actionBlock_ = b;
    actionRequested_ = true;
}

void App::blockMenu(const Block& b, const char* label) {
    if (!netControlSupported()) return;
    const std::string no = blockRefusal(b);
    if (ImGui::MenuItem(label, nullptr, false, no.empty())) askAction(Action::Block, b);
    if (!no.empty() && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) ImGui::SetTooltip("%s", no.c_str());
}

void App::drawActionPrompt() {
    if (actionRequested_) {
        ImGui::OpenPopup("Confirmar");
        actionRequested_ = false;
        if (action_ == Action::Block) blocker_.refresh();  // para saber si el cortafuegos está activo
    }
    ImGui::SetNextWindowSize(ImVec2(620 * scale, 0));
    if (!ImGui::BeginPopupModal("Confirmar", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) return;
    const char* verb = "Cerrar conexión";
    if (action_ == Action::Close) {
        ImGui::TextWrapped("¿Cerrar la conexión de %s con %s?", actionConn_.pname.empty() ? "este programa" : actionConn_.pname.c_str(),
                           fmtAddr(actionConn_.rstr, actionConn_.rport, false).c_str());
        ImGui::TextDisabled("Se corta en el acto. El programa puede volver a conectarse enseguida.");
    } else if (action_ == Action::Block) {
        verb = "Bloquear";
        ImGui::TextWrapped(actionBlock_.program ? "¿Impedir que este programa use la red?" : "¿Cortar toda comunicación con esta IP?");
        ImGui::TextWrapped("%s", actionBlock_.target.c_str());
        ImGui::Spacing();
        ImGui::TextDisabled("Crea dos reglas en el cortafuegos de Windows (entrada y salida).");
        ImGui::TextDisabled("Siguen activas al cerrar NetAnalyzer, hasta que las quites en la pestaña Bloqueos.");
        ImGui::PushStyleColor(ImGuiCol_Text, kVtWarn);
        if (const std::string w = blockWarning(actionBlock_); !w.empty()) ImGui::TextWrapped("%s", w.c_str());
        if (const Blocker::State st = blocker_.state(); st.loaded && !st.firewallOn)
            ImGui::TextWrapped("El cortafuegos de Windows está desactivado: la regla no tendrá efecto hasta que lo actives.");
        ImGui::PopStyleColor();
    } else {
        verb = "Desbloquear";
        ImGui::TextWrapped("¿Volver a permitir la conexión?");
        ImGui::TextWrapped("%s", actionBlock_.target.c_str());
        ImGui::TextDisabled("Quita del cortafuegos las reglas que creó NetAnalyzer.");
    }
    ImGui::Spacing();
    const bool danger = action_ != Action::Unblock;
    if (danger) {
        ImGui::PushStyleColor(ImGuiCol_Button, withAlpha(kRed, 0.75f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, kRed);
    }
    if (ImGui::Button(verb, ImVec2(150 * scale, 0))) {
        if (action_ == Action::Block) {
            blocker_.add(actionBlock_);
        } else if (action_ == Action::Unblock) {
            blocker_.remove(actionBlock_);
        } else {
            // Mientras se confirmaba pudo cerrarse y reutilizarse el puerto: tiene que seguir siendo la misma.
            const auto it = tracker_.live.find(keyOf(actionConn_));
            std::string err;
            if (it == tracker_.live.end() || it->second.st == LiveConn::St::Closed || it->second.c.pid != actionConn_.pid)
                toast("La conexión ya estaba cerrada");
            else if (closeConnection(actionConn_, err)) toast("Conexión cerrada");
            else toast("No se pudo cerrar: " + err, true);
            collector_.refreshNow();
        }
        ImGui::CloseCurrentPopup();
    }
    if (danger) ImGui::PopStyleColor(2);
    ImGui::SameLine();
    if (ImGui::Button("Cancelar", ImVec2(120 * scale, 0)) || ImGui::IsKeyPressed(ImGuiKey_Escape))
        ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

void App::drawBlocks() {
    const double now = nowSeconds();
    if (std::fabs(now - blocksRead_) > 30) {  // también se pueden cambiar desde Windows
        blocksRead_ = now;
        blocker_.refresh();
    }
    const Blocker::State st = blocker_.state();
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("Bloqueos creados por NetAnalyzer en el cortafuegos de Windows. Las demás reglas no se muestran ni se tocan.");
    if (!st.error.empty()) ImGui::TextColored(kRed, "No se pudo leer el cortafuegos: %s", st.error.c_str());
    if (!st.firewallOn)
        ImGui::TextColored(kVtWarn, "El cortafuegos de Windows está desactivado: estos bloqueos no tienen efecto.");
    if (st.loaded && st.error.empty() && st.blocks.empty()) {
        ImGui::Dummy(ImVec2(0, 8 * scale));
        ImGui::TextUnformatted("No hay nada bloqueado.");
        ImGui::TextDisabled("Para bloquear, haz clic derecho sobre una conexión, un host o un proceso.");
        return;
    }
    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersOuter |
                                  ImGuiTableFlags_BordersV | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
    if (!ImGui::BeginTable("blocks", 4, flags)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Tipo", 0, 0.8f);
    ImGui::TableSetupColumn("Bloqueado", 0, 6.0f);
    ImGui::TableSetupColumn("Estado", 0, 1.2f);
    ImGui::TableSetupColumn("", ImGuiTableColumnFlags_NoResize, 1.0f);
    tableHeaders();
    for (size_t i = 0; i < st.blocks.size(); ++i) {
        const Block& b = st.blocks[i];
        ImGui::TableNextRow();
        ImGui::PushID(int(i));
        ImGui::TableNextColumn();
        ImGui::TextUnformatted(b.program ? "Programa" : "IP");
        ImGui::TableNextColumn();
        ImGui::TextUnformatted(b.target.c_str());
        ImGui::TableNextColumn();
        if (b.enabled) ImGui::TextColored(kRed, "bloqueado");
        else textMuted("desactivado en Windows");
        ImGui::TableNextColumn();
        if (ImGui::SmallButton("Desbloquear...")) askAction(Action::Unblock, b);
        ImGui::PopID();
    }
    ImGui::EndTable();
}

// ---- historial

// Anota lo visto en este muestreo. Se hace en todos: una conexión corta puede no estar ya en el siguiente.
void App::recordHistory(double now) {
    for (auto& [k, lc] : tracker_.live) {
        const Conn& c = lc.c;
        // Localhost no aporta nada y el PID 0 de Windows son restos en TIME_WAIT sin dueño.
        if (!c.hasRemote() || c.pid == 0 || ipScope(c.raddr) == Scope::Loopback) continue;
        const Bytes& b = lc.bytes;
        if (lc.st == LiveConn::St::Closed && lc.logged && b.in == lc.loggedIn && b.out == lc.loggedOut) continue;
        HistPending& p = histPending_[{c.pid, c.pname, c.raddr, c.rport, c.proto}];
        if (p.last == 0) p.first = now;
        p.last = now;
        p.in += int64_t(b.in - lc.loggedIn);
        p.out += int64_t(b.out - lc.loggedOut);
        lc.loggedIn = b.in;
        lc.loggedOut = b.out;
        if (!lc.logged) {
            lc.logged = true;
            ++p.count;
            p.first = std::min(p.first, lc.firstSeen);
        }
    }
}

void App::flushHistory() {
    histFlushed_ = nowSeconds();
    if (histPending_.empty()) return;
    std::vector<HistoryRow> rows;
    rows.reserve(histPending_.size());
    for (const auto& [key, p] : histPending_) {
        const auto& [pid, name, ip, port, proto] = key;
        HistoryRow r;
        r.ip = ip.str();
        const HostIntel& host = hostIntel(ip, r.ip);
        r.proc = name;
        r.path = procIntel(pid, name).path;
        r.host = host.name;
        r.org = orgOf(host.rep, host.vt);
        r.country = countryOf(host.rep, host.vt);
        r.port = port;
        r.proto = proto;
        r.first = p.first;
        r.last = p.last;
        r.count = p.count;
        r.in = p.in;
        r.out = p.out;
        rows.push_back(std::move(r));
    }
    histPending_.clear();
    history_.add(std::move(rows));
}

void App::checkNewCountries() {
    for (const HistoryRow& h : history_.takeNewCountries()) {
        if (!settings.newCountry) continue;
        fillHistory(h);
        if (mutedRow()) continue;
        alert("pais\n" + h.proc + "\n" + h.country, false, "País nuevo: " + h.country,
              h.proc + " -> " + fmtAddr(h.ip, uint16_t(h.port), h.ip.find(':') != std::string::npos) +
                  (h.host.empty() ? h.org.empty() ? "" : " (" + h.org + ")" : " (" + h.host + ")"),
              "proc:=" + quoteTerm(h.proc) + " pais:" + h.country);
    }
}

void App::fillHistory(const HistoryRow& h) {
    hay_.clear();
    hay_.add(Field::Proto, protoName(h.proto));
    hay_.add(Field::Proc, h.proc);
    hay_.add(Field::Ip, h.ip);
    hay_.add(Field::Port, std::to_string(h.port));
    hay_.add(Field::Service, serviceName(uint16_t(h.port), h.proto));
    hay_.add(Field::Host, h.host);
    hay_.add(Field::Org, h.org);
    hay_.add(Field::Country, h.country);
    hay_.add(Field::Path, h.path);
}

void App::queryHistory() {
    static const double kRanges[] = {86400, 7 * 86400.0, 30 * 86400.0, 1e10};
    histQueried_ = nowSeconds();
    history_.query(std::max(0.0, histQueried_ - kRanges[settings.historyRange]));
}

void App::rebuildHistory() {
    histStale_ = false;
    histRows_.clear();
    histHasBytes_ = false;
    for (const HistoryRow& h : histData_) {
        if (!query_.empty()) {
            fillHistory(h);
            if (!query_.match(hay_)) continue;
        }
        histRows_.push_back(&h);
        histHasBytes_ |= h.in + h.out > 0;
    }
    histSort_.dirty = true;
}

void App::background() {
    if (firstFrame_) return;  // aún sin ajustes: los muestreos esperan en la cola
    poll();
    if (dirty_) {
        rebuildViews();
        dirty_ = false;
    }
    if (capture_.running()) refreshFlows();
}

const App::HostIntel& App::hostIntel(const IpAddr& ip, const std::string& ipStr) {
    auto [it, inserted] = hostIntel_.try_emplace(ip);
    if (inserted) {
        it->second.name = resolver_.name(ip);
        it->second.rep = rep_.lookup(ip);
        if (vtActive()) it->second.vt = vt_.ip(ip, ipStr);
    }
    return it->second;
}

const App::ProcIntel& App::procIntel(int pid, const std::string& name) {
    auto [it, inserted] = procIntel_.try_emplace({pid, name});
    if (inserted) {
        it->second.path = exePath(pid, name);
        if (vtActive()) it->second.vt = vt_.process(pid, name);
        it->second.d = procInfo_.lookup(pid, name, it->second.path);
    }
    return it->second;
}

void App::alert(const std::string& key, bool malicious, const std::string& source, const std::string& text,
                const std::string& filter) {
    if (alerted_.size() > kMaxAlerted) alerted_.clear();
    if (!alerted_.insert(key).second) return;
    alertLog_.push_front({nowSeconds(), malicious, source, text, filter});
    if (alertLog_.size() > kMaxAlertLog) alertLog_.pop_back();
    toast(source + ": " + text, true);
    if (onAlert) onAlert();
}

bool App::hasRules(Rule::Action a) const {
    for (const Rule& r : settings.rules)
        if (r.enabled && r.action == a) return true;
    return false;
}

bool App::mutedRow() const {
    for (const Rule& r : settings.rules)
        if (r.enabled && r.action == Rule::Action::Mute && r.filter.match(hay_)) return true;
    return false;
}

// Un host se silencia solo si la regla cubre todo lo que habla con él: "proc:chrome" no debe callar la
// alerta de una IP maliciosa a la que también se conecta otro programa.
bool App::muted(const Rule& r, const HostStats& h, const HostIntel& info) {
    static const std::set<std::string> kNoProc = {""};
    static const std::set<std::pair<int, int>> kNoPort = {{-1, 0}};
    for (const std::string& proc : h.procs.empty() ? kNoProc : h.procs) {
        for (const auto& [proto, port] : h.ports.empty() ? kNoPort : h.ports) {
            hay_.clear();
            hay_.add(Field::Ip, h.ipStr);
            hay_.add(Field::Host, info.name);
            hay_.add(Field::Org, orgOf(info.rep, info.vt));
            hay_.add(Field::Country, countryOf(info.rep, info.vt));
            hay_.add(Field::Any, info.rep.lists);
            hay_.add(Field::Proc, proc);
            if (proto >= 0) {
                hay_.add(Field::Proto, protoName(Proto(proto)));
                hay_.add(Field::Port, std::to_string(port));
                hay_.add(Field::Service, serviceName(uint16_t(port), Proto(proto)));
            }
            if (!r.filter.match(hay_)) return false;
        }
    }
    return true;
}

bool App::mutedHost(const HostStats& h, const HostIntel& info) {
    for (const Rule& r : settings.rules)
        if (r.enabled && r.action == Rule::Action::Mute && muted(r, h, info)) return true;
    return false;
}

// El propio proceso y los que están por encima: así arbol:PID encuentra también a sus descendientes.
void App::addTree(int pid, const ProcDetails& d) {
    if (pid <= 0) return;
    hay_.add(Field::Tree, std::to_string(pid));
    for (int up : d.ancestors) hay_.add(Field::Tree, std::to_string(up));
}

void App::fillConn(const Conn& c, const HostIntel& host, const ProcIntel& proc) {
    hay_.clear();
    hay_.add(Field::Proto, protoName(c.proto));
    hay_.add(Field::Proc, c.pname);
    for (const std::string& s : proc.d.services) hay_.add(Field::Proc, s);
    hay_.add(Field::Pid, pidText(c.pid));
    hay_.add(Field::Ip, c.lstr);
    hay_.add(Field::Port, std::to_string(c.lport));
    hay_.add(Field::Any, c.lstr + ":" + std::to_string(c.lport));
    if (c.hasRemote()) {
        hay_.add(Field::Ip, c.rstr);
        hay_.add(Field::Port, std::to_string(c.rport));
        hay_.add(Field::Any, c.rstr + ":" + std::to_string(c.rport));
        if (const auto h = tracker_.hosts.find(c.raddr); h != tracker_.hosts.end() && h->second.beacon.periodic()) {
            hay_.add(Field::Any, "periodico");
            hay_.add(Field::Any, "periódico");
        }
    }
    hay_.add(Field::Service, connService(c));
    hay_.add(Field::Host, host.name);
    hay_.add(Field::State, c.status);
    hay_.add(Field::Any, scopeName(ipScope(c.raddr)));
    hay_.add(Field::Org, orgOf(host.rep, host.vt));
    hay_.add(Field::Country, countryOf(host.rep, host.vt));
    hay_.add(Field::Any, host.rep.label());
    hay_.add(Field::Any, host.rep.lists);
    hay_.add(Field::Any, host.vt.verdict());
    hay_.add(Field::Any, proc.vt.verdict());
    hay_.add(Field::Path, proc.path);
    hay_.add(Field::Signer, proc.d.sign.label());
    hay_.add(Field::Parent, proc.d.parentLabel());
    addTree(c.pid, proc.d);
}

void App::fillProc(const ProcStats& p, const ProcIntel& info) {
    hay_.clear();
    hay_.add(Field::Proc, p.name);
    for (const std::string& s : info.d.services) hay_.add(Field::Proc, s);
    hay_.add(Field::Pid, pidText(p.pid));
    hay_.add(Field::Path, info.path);
    hay_.add(Field::Any, info.vt.verdict());
    hay_.add(Field::Signer, info.d.sign.label());
    hay_.add(Field::Parent, info.d.parentLabel());
    addTree(p.pid, info.d);
}

// Pasa una conexión por las reglas de aviso. Las silenciadas no avisan ni se marcan.
void App::evalRules(const LiveConn& lc, const HostIntel& host, const ProcIntel& proc, double now, bool& ruled) {
    const Conn& c = lc.c;
    fillConn(c, host, proc);
    for (const Rule& r : settings.rules) {
        if (!r.enabled || r.action != Rule::Action::Alert || !r.filter.match(hay_)) continue;
        // El nombre, la organización o la firma llegan unos instantes después que la conexión. Una regla como
        // "-org:microsoft" espera a tenerlos (hasta 10 s, o al cierre) para no avisar por un dato pendiente.
        if (lc.st != LiveConn::St::Closed && now - lc.firstSeen < 10) {
            const bool pub = ipScope(c.raddr) == Scope::Public;
            const Filter& f = r.filter;
            const Signature::St sign = proc.d.sign.st;
            if ((c.hasRemote() && f.excludes(Field::Host) && host.name.empty()) ||
                (pub && f.excludes(Field::Org) && orgOf(host.rep, host.vt).empty()) ||
                (pub && f.excludes(Field::Country) && countryOf(host.rep, host.vt).empty()) ||
                (f.excludes(Field::Signer) && sign == Signature::St::Pending) ||
                ((f.excludes(Field::Parent) || f.excludes(Field::Tree) || f.excludes(Field::Proc)) && c.pid > 0 && !proc.d.ready))
                continue;
        }
        if (mutedRow()) return;
        ruled = true;
        const std::string who = c.pname.empty() ? "PID " + pidText(c.pid) : c.pname;
        const std::string where = c.hasRemote() ? c.rstr : fmtAddr(c.lstr, c.lport, c.laddr.family == 6);
        std::string text = who + (c.hasRemote() ? " -> " : " en ") +
                           (c.hasRemote() ? fmtAddr(c.rstr, c.rport, c.raddr.family == 6) : where);
        if (!host.name.empty()) text += " (" + host.name + ")";
        std::string filter = c.pname.empty() ? "pid:" + pidText(c.pid) : "proc:=" + quoteTerm(c.pname);
        if (c.hasRemote()) filter += " ip:=" + c.rstr;
        // Un aviso por regla, programa y destino: las conexiones repetidas no molestan.
        alert("regla\n" + r.text + "\n" + who + "\n" + where, false, r.name, text, filter);
    }
}

bool App::passConn(const Conn& c) const {
    if (c.proto == Proto::TCP && !settings.tcp) return false;
    if (c.proto == Proto::UDP && !settings.udp) return false;
    const bool remote = c.hasRemote();
    if (!settings.listening && !remote) return false;
    if (!settings.localhost && remote && ipScope(c.raddr) == Scope::Loopback) return false;
    if (settings.onlyEstablished && c.proto == Proto::TCP && std::strcmp(c.status, "ESTABLISHED") != 0) return false;
    return true;
}

void App::parseFilter() {
    query_.parse(filter_);
    histStale_ = true;
    dirty_ = true;
}

void App::setFilter(const std::string& text) {
    std::snprintf(filter_, sizeof filter_, "%s", text.c_str());
    parseFilter();
}

void App::rebuildViews() {
    const bool filtering = !query_.empty();
    const double now = nowSeconds();
    // Además de cuando cambia algo, se renueva cada minuto para reintentar fallos y datos caducados.
    if (intelStale_ || now - intelBuilt_ > 60 || now < intelBuilt_) {
        hostIntel_.clear();
        procIntel_.clear();
        if (pathCache_.size() > 4096) pathCache_.clear();
        intelStale_ = false;
        intelBuilt_ = now;
    }
    // Los eventos solo se preparan si se van a ver (ensureEventRows).
    eventRows_.clear();
    hostEventRows_.clear();
    eventRowsReady_ = hostEventRowsReady_ = false;

    static const HostIntel kNoHost;
    const bool alertRules = hasRules(Rule::Action::Alert), muteRules = hasRules(Rule::Action::Mute);
    ruleHits_ = 0;
    connRows_.clear();
    connRows_.reserve(tracker_.live.size());
    for (auto& [k, lc] : tracker_.live) {
        const Conn& c = lc.c;
        const bool visible = passConn(c);
        if (!visible && !alertRules) continue;
        const HostIntel& host = c.hasRemote() ? hostIntel(c.raddr, c.rstr) : kNoHost;
        const ProcIntel& proc = procIntel(c.pid, c.pname);
        bool ruled = false;
        if (alertRules) evalRules(lc, host, proc, now, ruled);  // también lo que la vista oculta
        ruleHits_ += ruled && lc.st != LiveConn::St::Closed;
        if (!visible) continue;
        const ConnRow r{&lc, &host, &proc, ruled};
        if (filtering) {
            fillConn(c, host, proc);
            if (!query_.match(hay_)) continue;
        }
        connRows_.push_back(r);
    }
    connSort_.dirty = true;

    // Alertas (reputación + VirusTotal): todos los hosts y procesos vistos, no solo los filtrados.
    vtAlerts_ = vtMalicious_ = 0;
    auto countAlert = [this](int severity) {
        if (severity >= 1) ++vtAlerts_;
        if (severity == 2) ++vtMalicious_;
    };

    hostRows_.clear();
    hostRows_.reserve(tracker_.hosts.size());
    for (auto& [ip, h] : tracker_.hosts) {
        const HostIntel& info = hostIntel(ip, h.ipStr);
        const int severity = std::max(info.vt.severity(), info.rep.severity);
        if (severity >= 1 && !(muteRules && mutedHost(h, info))) {
            countAlert(severity);
            if (severity == 2)
                alert(h.ipStr, true, "Malicioso",
                      (info.name.empty() ? h.ipStr : h.ipStr + " (" + info.name + ")") +
                          (h.procsStr.empty() ? "" : " <- " + h.procsStr),
                      "ip:=" + h.ipStr);
        }
        if (!settings.localhost && h.scope == Scope::Loopback) continue;
        if (settings.hostsOnlyActive && h.active == 0) continue;
        if (filtering) {
            hay_.clear();
            hay_.add(Field::Ip, h.ipStr);
            hay_.add(Field::Host, info.name);
            hay_.add(Field::Any, scopeName(h.scope));
            for (const std::string& name : h.procs) hay_.add(Field::Proc, name);
            for (const auto& [proto, port] : h.ports) {
                hay_.add(Field::Proto, protoName(Proto(proto)));
                hay_.add(Field::Port, std::to_string(port));
                hay_.add(Field::Service, serviceName(uint16_t(port), Proto(proto)));
            }
            hay_.add(Field::Any, h.portsStr);
            hay_.add(Field::Org, orgOf(info.rep, info.vt));
            hay_.add(Field::Country, countryOf(info.rep, info.vt));
            if (!info.rep.asn.empty()) hay_.add(Field::Any, "AS" + info.rep.asn);
            hay_.add(Field::Any, info.rep.label());
            hay_.add(Field::Any, info.rep.lists);
            hay_.add(Field::Any, info.vt.verdict());
            if (h.beacon.periodic()) {
                hay_.add(Field::Any, "periodico");
                hay_.add(Field::Any, "periódico");
            }
            if (!query_.match(hay_)) continue;
        }
        hostRows_.push_back({&h, &info});
    }
    hostSort_.dirty = true;

    // Top de hosts para la gráfica de barras (por IP o agrupado por dominio).
    barLabels_.clear();
    barValues_.clear();
    barHosts_.clear();
    std::vector<std::pair<double, std::string>> top;
    std::vector<IpAddr> topIps;
    if (settings.groupByDomain) {
        std::map<std::string, double> byDomain;
        for (const auto& r : hostRows_) byDomain[r.info->name.empty() ? r.h->ipStr : baseDomain(r.info->name)] += r.h->total;
        for (auto& [d, v] : byDomain) top.push_back({v, d});
        std::sort(top.begin(), top.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
    } else {
        std::vector<const HostRow*> sorted;
        for (const auto& r : hostRows_) sorted.push_back(&r);
        std::sort(sorted.begin(), sorted.end(), [](const HostRow* a, const HostRow* b) {
            return a->h->total != b->h->total ? a->h->total > b->h->total : a->h->ip < b->h->ip;
        });
        for (const HostRow* r : sorted) {
            top.push_back({double(r->h->total), r->info->name.empty() ? r->h->ipStr : r->info->name});
            topIps.push_back(r->h->ip);
        }
    }
    const size_t n = std::min<size_t>(top.size(), 15);
    for (size_t i = n; i-- > 0;) {  // al revés: ImPlot dibuja la barra 0 abajo
        std::string label = top[i].second;
        if (label.size() > 34) label = "..." + label.substr(label.size() - 31);
        barLabels_.push_back(label);
        barValues_.push_back(top[i].first);
        if (!settings.groupByDomain) barHosts_.push_back(topIps[i]);
    }

    procRows_.clear();
    for (auto& [pid, p] : tracker_.procs) {
        const ProcIntel& info = procIntel(p.pid, p.name);
        if (info.vt.severity() >= 1) {
            if (muteRules) fillProc(p, info);
            if (!muteRules || !mutedRow()) {
                countAlert(info.vt.severity());
                if (info.vt.severity() == 2)
                    alert(info.vt.sha256, true, "Malicioso", info.path.empty() ? p.name : info.path,
                          p.name.empty() ? "pid:" + pidText(p.pid) : "proc:=" + quoteTerm(p.name));
            }
        }
        if (settings.procsOnlyActive && p.activeTcp + p.activeUdp == 0) continue;
        if (filtering) {
            fillProc(p, info);
            if (!query_.match(hay_)) continue;
        }
        procRows_.push_back({&p, &info});
    }
    procSort_.dirty = true;

    hasDetail_ = false;
    if (hasSelHost_ && tracker_.hosts.count(selHost_)) {
        detailHost_ = selHost_;
        hasDetail_ = true;
    } else {
        const HostStats* best = nullptr;
        for (const auto& r : hostRows_)
            if (!best || r.h->total > best->total || (r.h->total == best->total && r.h->ip < best->ip)) best = r.h;
        if (best) {
            detailHost_ = best->ip;
            hasDetail_ = true;
        }
    }
}

void App::ensureEventRows() {
    if (eventRowsReady_) return;
    eventRowsReady_ = true;
    static const std::string kNone;
    eventRows_.clear();
    for (auto it = tracker_.events.rbegin(); it != tracker_.events.rend() && eventRows_.size() < 3000; ++it) {
        const Conn& c = it->c;
        if (!passConn(c)) continue;
        const HostIntel* info = c.hasRemote() ? &hostIntel(c.raddr, c.rstr) : nullptr;
        if (!query_.empty()) {
            hay_.clear();
            hay_.add(Field::Proto, protoName(c.proto));
            hay_.add(Field::Proc, c.pname);
            hay_.add(Field::Pid, pidText(c.pid));
            hay_.add(Field::Ip, c.lstr);
            hay_.add(Field::Port, std::to_string(c.lport));
            if (info) {
                hay_.add(Field::Ip, c.rstr);
                hay_.add(Field::Port, std::to_string(c.rport));
                hay_.add(Field::Any, c.rstr + ":" + std::to_string(c.rport));
                hay_.add(Field::Host, info->name);
                hay_.add(Field::Org, orgOf(info->rep, info->vt));
                hay_.add(Field::Country, countryOf(info->rep, info->vt));
            }
            hay_.add(Field::Service, connService(c));
            hay_.add(Field::State, it->open ? "abierta" : "cerrada");
            const ProcIntel& proc = procIntel(c.pid, c.pname);
            for (const std::string& name : proc.d.services) hay_.add(Field::Proc, name);
            hay_.add(Field::Path, proc.path);
            hay_.add(Field::Signer, proc.d.sign.label());
            hay_.add(Field::Parent, proc.d.parentLabel());
            addTree(c.pid, proc.d);
            if (!query_.match(hay_)) continue;
        }
        eventRows_.push_back({&*it, info ? &info->name : &kNone});
    }
}

void App::ensureHostEventRows() {
    if (hostEventRowsReady_) return;
    hostEventRowsReady_ = true;
    hostEventRows_.clear();
    auto it = hasDetail_ ? tracker_.hosts.find(detailHost_) : tracker_.hosts.end();
    if (it == tracker_.hosts.end()) return;
    const HostStats& h = it->second;
    const std::string* name = &hostIntel(h.ip, h.ipStr).name;
    for (auto e = h.events.rbegin(); e != h.events.rend(); ++e) hostEventRows_.push_back({&*e, name});
}

void App::rebuildSparks() {
    sparkTcp_.clear();
    sparkUdp_.clear();
    sparkNew_.clear();
    const size_t from = tracker_.timeline.size() > 60 ? tracker_.timeline.size() - 60 : 0;
    for (size_t i = from; i < tracker_.timeline.size(); ++i) {
        const Sample& s = tracker_.timeline[i];
        sparkTcp_.push_back(float(s.activeTcp));
        sparkUdp_.push_back(float(s.activeUdp));
        sparkNew_.push_back(float(s.rateTcp + s.rateUdp));
    }
}

// ------------------------------------------------------------------ ordenación

void App::sortConns() {
    const double now = viewNow();
    const int col = connSort_.col;
    const bool asc = connSort_.asc;
    std::stable_sort(connRows_.begin(), connRows_.end(), [&](const ConnRow& ra, const ConnRow& rb) {
        const Conn& a = ra.lc->c;
        const Conn& b = rb.lc->c;
        int r = 0;
        switch (col) {
            case CC_Proto: r = cmp3(a.proto, b.proto); break;
            case CC_Proc: r = cmpStrI(a.pname, b.pname); break;
            case CC_Pid: r = cmp3(a.pid, b.pid); break;
            case CC_Local: r = a.laddr == b.laddr ? cmp3(a.lport, b.lport) : cmp3(a.laddr, b.laddr); break;
            case CC_Remote: r = a.raddr == b.raddr ? cmp3(a.rport, b.rport) : cmp3(a.raddr, b.raddr); break;
            case CC_Port: r = cmp3(a.rport, b.rport); break;
            case CC_Service: r = cmpStrI(connService(a), connService(b)); break;
            case CC_Host: r = cmpStrI(ra.host->name, rb.host->name); break;
            case CC_State: r = std::strcmp(a.status, b.status); break;
            case CC_Scope: r = cmp3(int(ipScope(a.raddr)), int(ipScope(b.raddr))); break;
            case CC_Rep: r = cmp3(ra.host->rep.sortKey(), rb.host->rep.sortKey()); break;
            case CC_VtIp: r = cmp3(ra.host->vt.sortKey(), rb.host->vt.sortKey()); break;
            case CC_VtProc: r = cmp3(ra.proc->vt.sortKey(), rb.proc->vt.sortKey()); break;
            case CC_Duration: r = cmp3(ra.lc->age(now), rb.lc->age(now)); break;
            case CC_Since: r = cmp3(ra.lc->firstSeen, rb.lc->firstSeen); break;
            case CC_Down: r = cmp3(ra.lc->bytes.rateIn, rb.lc->bytes.rateIn); break;
            case CC_Up: r = cmp3(ra.lc->bytes.rateOut, rb.lc->bytes.rateOut); break;
            case CC_Bytes: r = cmp3(ra.lc->bytes.total(), rb.lc->bytes.total()); break;
            case CC_Signer: r = cmpSign(ra.proc->d.sign, rb.proc->d.sign); break;
            case CC_Parent: r = cmpStrI(ra.proc->d.parentLabel(), rb.proc->d.parentLabel()); break;
            case CC_Path: r = cmpStrI(ra.proc->path, rb.proc->path); break;
        }
        if (r == 0) r = cmp3(a.lport, b.lport);  // desempate estable entre muestreos
        if (r == 0) r = cmp3(a.raddr, b.raddr);
        return asc ? r < 0 : r > 0;
    });
}

void App::sortHosts() {
    const double now = viewNow();
    const int col = hostSort_.col;
    const bool asc = hostSort_.asc;
    std::stable_sort(hostRows_.begin(), hostRows_.end(), [&](const HostRow& ra, const HostRow& rb) {
        const HostStats& a = *ra.h;
        const HostStats& b = *rb.h;
        int r = 0;
        switch (col) {
            case HC_Ip: r = cmp3(a.ip, b.ip); break;
            case HC_Host: r = cmpStrI(ra.info->name, rb.info->name); break;
            case HC_Scope: r = cmp3(int(a.scope), int(b.scope)); break;
            case HC_Rep: r = cmp3(ra.info->rep.sortKey(), rb.info->rep.sortKey()); break;
            case HC_Vt: r = cmp3(ra.info->vt.sortKey(), rb.info->vt.sortKey()); break;
            case HC_Owner: r = cmpStrI(orgOf(ra.info->rep, ra.info->vt), orgOf(rb.info->rep, rb.info->vt)); break;
            case HC_Country: r = cmpStrI(countryOf(ra.info->rep, ra.info->vt), countryOf(rb.info->rep, rb.info->vt)); break;
            case HC_Total: r = cmp3(a.total, b.total); break;
            case HC_Active: r = cmp3(a.active, b.active); break;
            case HC_Rate: r = cmp3(a.ratePerMin(now), b.ratePerMin(now)); break;
            case HC_Down: r = cmp3(a.bytes.rateIn, b.bytes.rateIn); break;
            case HC_Up: r = cmp3(a.bytes.rateOut, b.bytes.rateOut); break;
            case HC_Bytes: r = cmp3(a.bytes.total(), b.bytes.total()); break;
            case HC_Beacon: r = cmp3(a.beacon.score, b.beacon.score); break;
            case HC_Avg: r = cmp3(a.avgInterval(), b.avgInterval()); break;
            case HC_Last: r = cmp3(a.lastInterval(), b.lastInterval()); break;
            case HC_Min: r = cmp3(a.minInterval, b.minInterval); break;
            case HC_Procs: r = cmpStrI(a.procsStr, b.procsStr); break;
            case HC_Ports: r = cmpStrI(a.portsStr, b.portsStr); break;
            case HC_First: r = cmp3(a.firstSeen, b.firstSeen); break;
            case HC_LastSeen: r = cmp3(a.lastSeen, b.lastSeen); break;
        }
        if (r == 0) r = cmp3(a.ip, b.ip);
        return asc ? r < 0 : r > 0;
    });
}

void App::sortProcs() {
    const int col = procSort_.col;
    const bool asc = procSort_.asc;
    std::stable_sort(procRows_.begin(), procRows_.end(), [&](const ProcRow& ra, const ProcRow& rb) {
        const ProcStats& a = *ra.p;
        const ProcStats& b = *rb.p;
        int r = 0;
        switch (col) {
            case PC_Name: r = cmpStrI(a.name, b.name); break;
            case PC_Pid: r = cmp3(a.pid, b.pid); break;
            case PC_Vt: r = cmp3(ra.info->vt.sortKey(), rb.info->vt.sortKey()); break;
            case PC_Down: r = cmp3(a.bytes.rateIn, b.bytes.rateIn); break;
            case PC_Up: r = cmp3(a.bytes.rateOut, b.bytes.rateOut); break;
            case PC_Bytes: r = cmp3(a.bytes.total(), b.bytes.total()); break;
            case PC_Signer: r = cmpSign(ra.info->d.sign, rb.info->d.sign); break;
            case PC_Parent: r = cmpStrI(ra.info->d.parentLabel(), rb.info->d.parentLabel()); break;
            case PC_Path: r = cmpStrI(ra.info->path, rb.info->path); break;
            case PC_Tcp: r = cmp3(a.activeTcp, b.activeTcp); break;
            case PC_Udp: r = cmp3(a.activeUdp, b.activeUdp); break;
            case PC_Listen: r = cmp3(a.listening, b.listening); break;
            case PC_Total: r = cmp3(a.total, b.total); break;
            case PC_Hosts: r = cmp3(a.hosts.size(), b.hosts.size()); break;
            case PC_Last: r = cmp3(a.lastSeen, b.lastSeen); break;
        }
        if (r == 0) r = cmp3(a.pid, b.pid);
        return asc ? r < 0 : r > 0;
    });
}

// ------------------------------------------------------------------ dibujo

void App::frame() {
    if (firstFrame_) {  // los ajustes se cargan del .ini en el primer NewFrame()
        firstFrame_ = false;
        collector_.setInterval(settings.interval);
        tracker_.setSampling(settings.interval, nowSeconds());
        resolver_.enabled = settings.dns;
        rep_.setEnabled(settings.reputation);
        history_.configure(settings.history, settings.historyDays);
        applyVtSettings();
        initContent();
        dirty_ = true;
    }
    poll();
    if (dirty_) {
        rebuildViews();
        dirty_ = false;
    }
    if (capture_.running()) refreshFlows();
    gScale = scale;
    gBold = fonts.bold;
    gSmall = fonts.label;
    gIcons = fonts.icons;
    gMono = fonts.mono;

    ImGuiIO& io = ImGui::GetIO();
    if (io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_F, false)) focusFilter_ = true;
    if (io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_P, false)) collector_.setPaused(!collector_.paused());
    if (io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_S, false)) exportCsv();
    if (ImGui::IsKeyPressed(ImGuiKey_F5, false)) collector_.refreshNow();
    if (io.KeyCtrl && !io.KeyAlt)  // AltGr = Ctrl+Alt: no confundir con AltGr+número
        for (int i = 0; i < kTabs; ++i)
            if (ImGui::IsKeyPressed(ImGuiKey(ImGuiKey_1 + i), false)) pendingTab_ = i;
    if (io.KeyCtrl && !io.WantTextInput && currentTab_ == 0 && ImGui::IsKeyPressed(ImGuiKey_C, false)) copySelectedConn();

    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(vp->WorkPos);
    ImGui::SetNextWindowSize(vp->WorkSize);
    const ImGuiWindowFlags wflags = ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove |
                                    ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBringToFrontOnFocus;
    ImGui::Begin("##main", nullptr, wflags);

    drawToolbar();
    ImGui::Dummy(ImVec2(0, 2 * scale));
    drawCards();

    // La barra de estado ocupa una franja fija abajo; el contenido llega justo hasta ella.
    const float statusH = ImGui::GetTextLineHeight() + 12 * scale;
    const ImGuiStyle& st = ImGui::GetStyle();
    ImGui::BeginChild("##content", ImVec2(0, -(statusH + st.ItemSpacing.y - st.WindowPadding.y)), ImGuiChildFlags_None,
                      ImGuiWindowFlags_NoScrollbar);
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(14 * scale, 8 * scale));
    const bool tabs = ImGui::BeginTabBar("##tabs");
    ImGui::PopStyleVar();
    if (tabs) {
        char label[64];
        std::snprintf(label, sizeof label, "Conexiones  \xC2\xB7  %zu###conns", connRows_.size());
        if (beginTab(label, 0)) {
            drawConnections();
            ImGui::EndTabItem();
        }
        std::snprintf(label, sizeof label, "Hosts / IPs  \xC2\xB7  %zu###hosts", hostRows_.size());
        if (beginTab(label, 1)) {
            drawHosts();
            ImGui::EndTabItem();
        }
        std::snprintf(label, sizeof label, "Procesos  \xC2\xB7  %zu###procs", procRows_.size());
        if (beginTab(label, 2)) {
            drawProcesses();
            ImGui::EndTabItem();
        }
        if (beginTab("Actividad###activity", 3)) {
            drawActivity();
            ImGui::EndTabItem();
        }
        std::snprintf(label, sizeof label, "Reglas y alertas  \xC2\xB7  %zu###rules", alertLog_.size());
        if (beginTab(label, 4)) {
            drawRules();
            ImGui::EndTabItem();
        }
        if (beginTab("Historial###history", 5)) {
            drawHistory();
            ImGui::EndTabItem();
        }
        if (netControlSupported() && beginTab("Bloqueos###blocks", 6)) {
            drawBlocks();
            ImGui::EndTabItem();
        }
        std::snprintf(label, sizeof label, capture_.running() ? "Contenido  \xC2\xB7  %zu###content" : "Contenido###content", flowList_.size());
        if (beginTab(label, 7)) {
            drawContent();
            ImGui::EndTabItem();
        }
        pendingTab_ = -1;
        ImGui::EndTabBar();
    }
    ImGui::EndChild();

    drawStatusBar();
    drawModals();
    ImGui::End();
}

// Pestaña con el texto atenuado si no está seleccionada y un subrayado de acento si lo está.
bool App::beginTab(const char* label, int index) {
    const bool wasCurrent = currentTab_ == index;
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(14 * scale, 8 * scale));
    ImGui::PushStyleColor(ImGuiCol_Text, wasCurrent ? kText : kMuted);
    if (gBold) ImGui::PushFont(gBold);
    const bool open =
        ImGui::BeginTabItem(label, nullptr, pendingTab_ == index ? ImGuiTabItemFlags_SetSelected : 0);
    if (gBold) ImGui::PopFont();
    ImGui::PopStyleColor();
    ImGui::PopStyleVar();
    if (!open) return false;
    currentTab_ = index;
    const ImVec2 a = ImGui::GetItemRectMin(), b = ImGui::GetItemRectMax();
    ImGui::GetWindowDrawList()->AddRectFilled(ImVec2(a.x + 6 * scale, b.y - 2 * scale), ImVec2(b.x - 6 * scale, b.y),
                                              ImGui::GetColorU32(kAccent), 1 * scale);
    return true;
}

// Mira que se arrastra hasta la ventana de un programa para ver sus conexiones.
void App::drawPicker() {
    const float h = ImGui::GetFrameHeight();
    const bool active = picker_.dragging();
    if (active) ImGui::PushStyleColor(ImGuiCol_Button, withAlpha(kAccent, 0.85f));
    const bool clicked = ImGui::Button("##picker", ImVec2(h, h));
    if (active) ImGui::PopStyleColor();
    const ImVec2 a = ImGui::GetItemRectMin(), b = ImGui::GetItemRectMax();
    const ImVec2 c((a.x + b.x) * 0.5f, (a.y + b.y) * 0.5f);
    const ImU32 col = ImGui::GetColorU32(ImGuiCol_Text);
    const float r = 6 * scale, in = 3 * scale, out = 9 * scale, w = 1.4f * scale;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddCircle(c, r, col, 0, w);
    dl->AddLine(ImVec2(c.x - out, c.y), ImVec2(c.x - in, c.y), col, w);
    dl->AddLine(ImVec2(c.x + in, c.y), ImVec2(c.x + out, c.y), col, w);
    dl->AddLine(ImVec2(c.x, c.y - out), ImVec2(c.x, c.y - in), col, w);
    dl->AddLine(ImVec2(c.x, c.y + in), ImVec2(c.x, c.y + out), col, w);
    if (!active)
        ImGui::SetItemTooltip("Arrastra esta mira hasta la ventana de un programa para ver sus conexiones.\n"
                              "NetAnalyzer se aparta mientras arrastras. Esc cancela.");
    if (!active && ImGui::IsItemActive() && ImGui::IsMouseDragging(ImGuiMouseButton_Left)) picker_.start();
    else if (clicked && !active) toast("Mantén pulsada la mira y suéltala sobre la ventana de un programa");
    if (picker_.update() == WindowPicker::State::Picked) showProgram(picker_.target().pid, picker_.target().name);
}

void App::showProgram(int pid, const std::string& name) {
    // Muchos programas (navegadores, Teams, VS Code...) abren sus conexiones desde un proceso hijo, no desde el de la
    // ventana. El Explorador es la excepción: de él cuelga casi todo lo que abre el usuario.
    const bool shell = toLower(name) == "explorer.exe";
    setFilter((shell ? "pid:" : "arbol:") + std::to_string(pid));
    pendingTab_ = 0;
    rebuildViews();  // ya, para saber si hay algo que enseñar
    dirty_ = false;
    const std::string who = (name.empty() ? "Proceso" : name) + " (PID " + std::to_string(pid) + ")";
    if (connRows_.empty()) toast(who + ": sin conexiones visibles ahora. Si abre alguna, aparecerá aquí");
    else toast("Conexiones de " + who + (shell ? "" : " y sus procesos hijos"));
}

void App::drawToolbar() {
    const ImGuiStyle& st = ImGui::GetStyle();
    const float sp = st.ItemSpacing.x;
    const float h = ImGui::GetFrameHeight();
    const bool paused = collector_.paused();
    const std::string pauseLbl = withIcon(paused ? ICON_PLAY : ICON_PAUSE, paused ? "Reanudar" : "Pausar") + "###pause";
    if (paused) {
        ImGui::PushStyleColor(ImGuiCol_Button, withAlpha(kAccent, 0.85f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, kAccent);
        ImGui::PushStyleColor(ImGuiCol_Border, kAccent);
    }
    if (ImGui::Button(pauseLbl.c_str(), ImVec2(112 * scale, 0))) collector_.setPaused(!paused);
    if (paused) ImGui::PopStyleColor(3);
    ImGui::SetItemTooltip(paused ? "Reanudar la captura (Ctrl+P)" : "Congelar la vista (Ctrl+P)");
    ImGui::SameLine();
    if (ImGui::Button(withIcon(ICON_REFRESH, "Actualizar").c_str())) collector_.refreshNow();
    ImGui::SetItemTooltip("Muestrear ahora (F5)");
    ImGui::SameLine();
    static const float kIntervals[] = {0.25f, 0.5f, 1.0f, 2.0f, 5.0f, 10.0f};
    char preview[32];
    std::snprintf(preview, sizeof preview, "Muestreo  %g s", settings.interval);
    ImGui::SetNextItemWidth(140 * scale);
    ImGui::PushStyleColor(ImGuiCol_Button, st.Colors[ImGuiCol_FrameBg]);  // flecha del combo sin bloque propio
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, st.Colors[ImGuiCol_FrameBgHovered]);
    const bool comboOpen = ImGui::BeginCombo("##interval", preview);
    ImGui::PopStyleColor(2);
    if (comboOpen) {
        for (float v : kIntervals) {
            char item[16];
            std::snprintf(item, sizeof item, "%g s", v);
            if (ImGui::Selectable(item, v == settings.interval)) {
                settings.interval = v;
                collector_.setInterval(v);
                tracker_.setSampling(v, nowSeconds());
                ImGui::MarkIniSettingsDirty();
            }
        }
        ImGui::EndCombo();
    }
    ImGui::SetItemTooltip("Cada cuánto se consulta al sistema. Conexiones más cortas que esto pueden no verse.");
    ImGui::SameLine();
    if (WindowPicker::supported()) {
        drawPicker();
        ImGui::SameLine();
    }

    // Acciones a la derecha; el filtro ocupa el hueco intermedio.
    const bool vtOn = vtActive();
    const std::string vtLbl = withIcon(ICON_SHIELD, vtOn ? "VirusTotal activo" : "VirusTotal") + "###vt";
    const std::string resetLbl = withIcon(ICON_RESET, "Reiniciar");
    const std::string exportLbl = withIcon(ICON_EXPORT, "Exportar CSV");
    auto btnW = [&](const std::string& s) { return ImGui::CalcTextSize(s.c_str(), nullptr, true).x + st.FramePadding.x * 2; };
    const float rightW = btnW(vtLbl) + btnW(resetLbl) + btnW(exportLbl) + sp * 2;
    const float filterW = std::max(220 * scale, ImGui::GetContentRegionAvail().x - rightW - h - btnW("Filtros") - sp * 3 - 16 * scale);

    if (focusFilter_) {
        ImGui::SetKeyboardFocusHere();
        focusFilter_ = false;
    }
    const ImVec2 fpos = ImGui::GetCursorScreenPos();
    const float iconPad = gIcons ? ImGui::GetFontSize() + 4 * scale : 0;
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(st.FramePadding.x + iconPad, st.FramePadding.y));
    if (filter_[0]) ImGui::PushStyleColor(ImGuiCol_Border, withAlpha(kAccent, 0.6f));
    ImGui::SetNextItemWidth(filterW);
    if (ImGui::InputTextWithHint("##filter", "Filtrar por IP, dominio, proceso, puerto, estado...   (puerto:443, -texto excluye)",
                                 filter_, sizeof filter_))
        parseFilter();
    if (filter_[0]) ImGui::PopStyleColor();
    ImGui::PopStyleVar();
    ImGui::SetItemTooltip("Ctrl+F. Varias palabras se combinan; \"-texto\" excluye.\n"
                          "Por campo: proc:  pid:  ip:  puerto:  host:  servicio:  estado:  org:  pais:  ruta:  proto:  firma:  padre:  arbol:\n"
                          "Valor exacto con =, p. ej. ip:=1.2.3.4. \"periodico\" muestra las conexiones periódicas.\n"
                          "Ejemplo: proc:chrome puerto:443 -estado:TIME_WAIT");
    if (gIcons)
        ImGui::GetWindowDrawList()->AddText(ImVec2(fpos.x + st.FramePadding.x, fpos.y + st.FramePadding.y),
                                            ImGui::GetColorU32(filter_[0] ? kAccent : kMuted), ICON_SEARCH);
    ImGui::SameLine(0, 4 * scale);
    ImGui::BeginDisabled(!filter_[0]);
    if (ImGui::Button("##clear", ImVec2(h, h))) setFilter("");
    {
        // Aspa dibujada a mano: el glifo del icono no queda centrado en el botón.
        const ImVec2 c((ImGui::GetItemRectMin().x + ImGui::GetItemRectMax().x) * 0.5f,
                       (ImGui::GetItemRectMin().y + ImGui::GetItemRectMax().y) * 0.5f);
        const float r = 4.5f * scale;
        const ImU32 col = ImGui::GetColorU32(ImGuiCol_Text);
        ImDrawList* dl = ImGui::GetWindowDrawList();
        dl->AddLine(ImVec2(c.x - r, c.y - r), ImVec2(c.x + r, c.y + r), col, 1.4f * scale);
        dl->AddLine(ImVec2(c.x - r, c.y + r), ImVec2(c.x + r, c.y - r), col, 1.4f * scale);
    }
    ImGui::EndDisabled();
    ImGui::SetItemTooltip("Limpiar filtro");
    ImGui::SameLine(0, 4 * scale);
    drawFiltersButton();

    ImGui::SameLine(ImGui::GetWindowContentRegionMax().x - rightW);
    if (vtOn) {
        const ImVec4 c = vtMalicious_ ? kVtBad : kGreen;
        ImGui::PushStyleColor(ImGuiCol_Button, withAlpha(c, 0.16f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, withAlpha(c, 0.26f));
        ImGui::PushStyleColor(ImGuiCol_Border, withAlpha(c, 0.55f));
    }
    if (ImGui::Button(vtLbl.c_str())) vtSettingsRequested_ = true;
    if (vtOn) ImGui::PopStyleColor(3);
    ImGui::SetItemTooltip("Comprobar IPs y ejecutables en VirusTotal (como Process Explorer)");
    ImGui::SameLine();
    if (ImGui::Button(resetLbl.c_str())) {
        tracker_.reset();
        hasSelHost_ = hasSelConn_ = false;
        rebuildSparks();
        seriesTs_ = -1;
        // Inmediato, no diferido: las tablas de este mismo frame apuntaban a datos ya borrados.
        rebuildViews();
        toast("Estadísticas reiniciadas");
    }
    ImGui::SetItemTooltip("Borra las estadísticas acumuladas");
    ImGui::SameLine();
    if (ImGui::Button(exportLbl.c_str())) exportCsv();
    ImGui::SetItemTooltip("Exporta la pestaña actual con el filtro aplicado (Ctrl+S)");

    // Segunda fila: interruptores de lo que se muestra y del análisis.
    bool changed = false;
    ImGui::AlignTextToFramePadding();
    textMuted("Mostrar");
    ImGui::SameLine();
    changed |= chip("TCP", &settings.tcp, kTcp);
    ImGui::SameLine();
    changed |= chip("UDP", &settings.udp, kUdp);
    ImGui::SameLine();
    changed |= chip("Solo ESTABLISHED", &settings.onlyEstablished, kGreen);
    ImGui::SameLine();
    changed |= chip("Escuchas / UDP sin destino", &settings.listening, kAccent);
    ImGui::SetItemTooltip("Muestra sockets LISTEN y UDP que no tienen IP remota fija (DNS, mDNS, QUIC...)");
    ImGui::SameLine();
    changed |= chip("Localhost", &settings.localhost, kAccent);
    ImGui::SameLine();
    vSeparator();
    ImGui::SameLine();
    textMuted("Análisis");
    ImGui::SameLine();
    if (chip("Resolver nombres", &settings.dns, kAccent)) {
        resolver_.enabled = settings.dns;
        intelStale_ = changed = true;
    }
    ImGui::SetItemTooltip("Resuelve el nombre (DNS inverso) de cada IP remota");
    ImGui::SameLine();
    if (chip("Reputación", &settings.reputation, kGreen)) {
        rep_.setEnabled(settings.reputation);
        intelStale_ = changed = true;
    }
    ImGui::SetItemTooltip("Marca las IPs que aparecen en listas negras públicas (abuse.ch, Spamhaus, IPsum,\n"
                          "Emerging Threats, CINS, blocklist.de, Tor) y muestra la organización de cada IP.\n"
                          "Sin API key ni límites: las listas se descargan y se consultan en tu equipo.");
    if (TrafficMonitor::supported()) {
        ImGui::SameLine();
        bool on = settings.traffic && elevated_;
        if (chip("Tráfico", &on, kUdp)) {
            if (elevated_) {
                settings.traffic = on;
                trafficTried_ = -1e9;
                changed = true;
            } else {
                settings.traffic = true;
                askAdmin("Windows solo deja medir el tráfico de cada programa a un administrador.");
            }
        }
        if (!elevated_) ImGui::SetItemTooltip("Bytes que envía y recibe cada conexión y programa.\nHace falta abrir NetAnalyzer como administrador.");
        else if (!trafficError_.empty() && !traffic_.running()) ImGui::SetItemTooltip("No se puede medir: %s", trafficError_.c_str());
        else ImGui::SetItemTooltip("Mide los bytes que envía y recibe cada conexión y programa (no ve el contenido)");
    }
    if (changed) settingsChanged();
}

void App::drawCards() {
    const double rate = tracker_.timeline.empty() ? 0
                                                  : tracker_.timeline.back().rateTcp + tracker_.timeline.back().rateUdp;
    char hosts[32], rateStr[32];
    std::snprintf(hosts, sizeof hosts, "%d / %zu", tracker_.activeHosts, tracker_.hosts.size());
    std::snprintf(rateStr, sizeof rateStr, "%.1f", rate);
    const bool alertsOn = settings.reputation || vtActive() || hasRules(Rule::Action::Alert);
    const std::string vtValue = std::to_string(vtAlerts_ + ruleHits_);
    const ImVec4 vtCol = vtMalicious_ ? kVtBad : (vtAlerts_ ? kVtWarn : ruleHits_ ? kViolet : kGreen);

    struct Card { const char* title; std::string value; ImVec4 color; const std::vector<float>* spark; const char* tip; };
    const Card cards[] = {
        {"TCP ACTIVAS", std::to_string(tracker_.activeTcp), kTcp, &sparkTcp_, "Sockets TCP abiertos ahora (incluye LISTEN)"},
        {"UDP ACTIVOS", std::to_string(tracker_.activeUdp), kUdp, &sparkUdp_, "Sockets UDP abiertos ahora"},
        {"HOSTS ACTIVOS / VISTOS", hosts, kViolet, nullptr, "IPs remotas distintas: con conexión ahora / en total"},
        {"PROCESOS CON RED", std::to_string(tracker_.activeProcs), kAccent, nullptr, "Procesos con algún socket abierto"},
        {"NUEVAS CONEXIONES / S", rateStr, kGreen, &sparkNew_, "Aperturas detectadas en el último muestreo"},
        {"CONEXIONES VISTAS", std::to_string(tracker_.totalOpens), kMuted, nullptr, "Total desde el inicio"},
        {"ALERTAS", vtValue, vtCol, nullptr,
         "IPs en listas negras públicas y, si VirusTotal está activo, IPs o ejecutables detectados,\n"
         "más las conexiones abiertas que cumplen tus reglas. Clic: ver las alertas.\n"
         "Filtra por \"malicioso\" o \"sospechoso\" para verlos."},
    };
    const int n = int(sizeof cards / sizeof cards[0]) - (alertsOn ? 0 : 1);  // la última es la de alertas
    const ImGuiStyle& st = ImGui::GetStyle();
    const float sp = st.ItemSpacing.x;
    const float w = (ImGui::GetContentRegionAvail().x - sp * (n - 1)) / n;
    ImFont* labelFont = gSmall ? gSmall : ImGui::GetFont();
    ImFont* big = fonts.big ? fonts.big : ImGui::GetFont();
    const float smallPx = fontPx(labelFont), bigPx = fontPx(big);
    const float pad = 14 * scale;
    const float h = pad * 2 + smallPx + 6 * scale + bigPx;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    for (int i = 0; i < n; ++i) {
        const Card& c = cards[i];
        const bool isAlerts = i == int(sizeof cards / sizeof cards[0]) - 1;
        ImGui::PushID(i);
        const ImVec2 p = ImGui::GetCursorScreenPos();
        ImGui::InvisibleButton("##card", ImVec2(w, h));
        const bool hov = ImGui::IsItemHovered();
        if (isAlerts && ImGui::IsItemClicked()) pendingTab_ = 4;
        if (c.tip) ImGui::SetItemTooltip("%s", c.tip);
        const ImVec2 q(p.x + w, p.y + h);
        dl->AddRectFilled(p, q, ImGui::GetColorU32(ImGuiCol_ChildBg), st.ChildRounding);
        dl->AddRect(p, q, ImGui::GetColorU32(hov ? ImVec4(1, 1, 1, 0.12f) : st.Colors[ImGuiCol_Border]),
                    st.ChildRounding);
        if (c.spark)
            drawSpark(dl, ImVec2(p.x + w * 0.50f, p.y + pad + smallPx + 2 * scale), ImVec2(q.x - pad * 0.75f, q.y - pad * 0.7f),
                      *c.spark, c.color);
        dl->AddCircleFilled(ImVec2(p.x + pad + 3 * scale, p.y + pad + smallPx * 0.5f + 0.5f), 3.5f * scale,
                            ImGui::GetColorU32(c.color));
        dl->PushClipRect(p, ImVec2(q.x - pad * 0.5f, q.y), true);
        dl->AddText(labelFont, smallPx, ImVec2(p.x + pad + 13 * scale, p.y + pad), ImGui::GetColorU32(kMuted), c.title);
        dl->AddText(big, bigPx, ImVec2(p.x + pad, p.y + pad + smallPx + 6 * scale),
                    ImGui::GetColorU32(isAlerts ? c.color : kText), c.value.c_str());
        dl->PopClipRect();
        ImGui::PopID();
        if (i + 1 < n) ImGui::SameLine();
    }
}

void App::ipIntelMenu(const std::string& ip) {
    if (ImGui::MenuItem("Ver IP en AbuseIPDB")) openInBrowser("https://www.abuseipdb.com/check/" + ip);
    if (ImGui::MenuItem("Ver IP en VirusTotal")) openInBrowser("https://www.virustotal.com/gui/ip-address/" + ip);
    if (settings.vtEnabled && ImGui::MenuItem("Volver a comprobar IP en VirusTotal")) vt_.recheckIp(ip);
}

// Silenciar solo se ofrece donde hay algo que silenciar.
void App::muteMenu(const std::string& ip, const HostIntel& info) {
    if (std::max(info.vt.severity(), info.rep.severity) < 1 || !ImGui::MenuItem("Silenciar alertas de esta IP")) return;
    Rule r;
    r.action = Rule::Action::Mute;
    r.name = "Silenciar " + ip;
    r.text = "ip:=" + ip;
    r.prepare();
    settings.rules.push_back(std::move(r));
    settingsChanged();
    toast("Alertas de " + ip + " silenciadas (se deshace en Reglas y alertas)");
}

const std::string& App::exePath(int pid, const std::string& name) {
    auto it = pathCache_.find(pid);
    if (it == pathCache_.end() || it->second.first != name)
        it = pathCache_.insert_or_assign(pid, std::make_pair(name, processPath(pid))).first;
    return it->second.second;
}

void App::vtProcMenu(int pid, const std::string& name, const VtResult& vt, const std::string& path) {
    if (!vt.sha256.empty() && ImGui::MenuItem("Ver ejecutable en VirusTotal"))
        openInBrowser("https://www.virustotal.com/gui/file/" + vt.sha256);
    if (settings.vtEnabled && pid > 4 && ImGui::MenuItem("Volver a comprobar ejecutable en VirusTotal"))
        vt_.recheckProcess(pid, name);
    if (!path.empty() && ImGui::MenuItem("Copiar ruta del ejecutable")) ImGui::SetClipboardText(path.c_str());
}

void App::connMenu(const Conn& c, const std::string& host, const ProcIntel& proc) {
    if (c.hasRemote()) {
        if (ImGui::MenuItem("Copiar IP remota")) ImGui::SetClipboardText(c.rstr.c_str());
        if (ImGui::MenuItem("Copiar IP:puerto"))
            ImGui::SetClipboardText(fmtAddr(c.rstr, c.rport, c.raddr.family == 6).c_str());
        if (!host.empty() && ImGui::MenuItem("Copiar host / dominio")) ImGui::SetClipboardText(host.c_str());
        if (ImGui::MenuItem("Filtrar por esta IP")) setFilter(c.rstr);
        if (ImGui::MenuItem("Ver en la pestaña Hosts")) {
            selHost_ = c.raddr;
            hasSelHost_ = true;
            pendingTab_ = 1;
            dirty_ = true;
        }
        if (ImGui::MenuItem("Buscar IP en ipinfo.io")) openInBrowser("https://ipinfo.io/" + c.rstr);
        if (ipScope(c.raddr) == Scope::Public) ipIntelMenu(c.rstr);
        muteMenu(c.rstr, hostIntel(c.raddr, c.rstr));
        ImGui::Separator();
    }
    if (ImGui::MenuItem("Ver detalles y contenido", "Doble clic")) showContent(c);
    if (c.pid > 0 && ImGui::MenuItem("Ficha del proceso...")) openProcCard(c.pid, c.pname);
    if (ImGui::MenuItem("Copiar fila")) ImGui::SetClipboardText(connText(c).c_str());
    if (!c.pname.empty() && ImGui::MenuItem("Filtrar por este proceso")) setFilter(quoteTerm(c.pname));
    if (ImGui::MenuItem("Crear regla a partir de esta conexión...")) {
        Rule rule;
        rule.text = c.pname.empty() ? "" : "proc:=" + quoteTerm(c.pname);
        if (c.hasRemote()) rule.text += " ip:=" + c.rstr;
        editRule(-1, rule);
    }
    vtProcMenu(c.pid, c.pname, proc.vt, proc.path);
    if (netControlSupported()) {
        ImGui::Separator();
        if (canCloseConnection(c) && ImGui::MenuItem("Cerrar esta conexión...")) {
            actionConn_ = c;
            askAction(Action::Close, {});
        }
        if (c.hasRemote()) blockMenu(ipBlock(c.raddr), "Bloquear esta IP...");
        if (c.pid > 4) blockMenu({true, proc.path}, "Bloquear este programa...");
    }
    if (c.pid > 4 && ImGui::MenuItem("Terminar proceso...")) requestKill(c.pid, c.pname);
}

std::string App::connText(const Conn& c) {
    std::string out = std::string(protoName(c.proto)) + "\t" + c.pname + "\t" + pidText(c.pid) + "\t" +
                      fmtAddr(c.lstr, c.lport, c.laddr.family == 6) + "\t" +
                      fmtAddr(c.rstr, c.rport, c.raddr.family == 6) + "\t" + c.status;
    if (c.hasRemote()) {
        const HostIntel& info = hostIntel(c.raddr, c.rstr);
        out += "\t" + info.name + "\t" + orgOf(info.rep, info.vt);
    }
    return out;
}

void App::copySelectedConn() {
    auto it = hasSelConn_ ? tracker_.live.find(selConn_) : tracker_.live.end();
    if (it == tracker_.live.end()) return;
    ImGui::SetClipboardText(connText(it->second.c).c_str());
    toast("Conexión copiada");
}

void App::drawConnections() {
    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable | ImGuiTableFlags_Hideable |
                                  ImGuiTableFlags_Sortable | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersOuter |
                                  ImGuiTableFlags_BordersV | ImGuiTableFlags_ScrollX | ImGuiTableFlags_ScrollY |
                                  ImGuiTableFlags_SizingFixedFit;
    if (!ImGui::BeginTable("conns", CC_Count, flags)) return;
    const float s = scale;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Proto", ImGuiTableColumnFlags_NoHide, 52 * s, CC_Proto);
    ImGui::TableSetupColumn("Proceso", 0, 160 * s, CC_Proc);
    ImGui::TableSetupColumn("PID", 0, 60 * s, CC_Pid);
    ImGui::TableSetupColumn("Local", 0, 170 * s, CC_Local);
    ImGui::TableSetupColumn("IP remota", 0, 140 * s, CC_Remote);
    ImGui::TableSetupColumn("Puerto", 0, 50 * s, CC_Port);
    ImGui::TableSetupColumn("Servicio", 0, 75 * s, CC_Service);
    ImGui::TableSetupColumn("Host / Dominio", 0, 230 * s, CC_Host);
    ImGui::TableSetupColumn("Estado", 0, 100 * s, CC_State);
    ImGui::TableSetupColumn("Ámbito", 0, 65 * s, CC_Scope);
    ImGui::TableSetupColumn("Reputación", ImGuiTableColumnFlags_PreferSortDescending | repColumnFlags(), 90 * s, CC_Rep);
    ImGui::TableSetupColumn("VT IP", ImGuiTableColumnFlags_PreferSortDescending | vtColumnFlags(), 70 * s, CC_VtIp);
    ImGui::TableSetupColumn("VT proceso", ImGuiTableColumnFlags_PreferSortDescending | vtColumnFlags(), 85 * s,
                            CC_VtProc);
    ImGui::TableSetupColumn("Duración", 0, 80 * s, CC_Duration);
    ImGui::TableSetupColumn("Desde", ImGuiTableColumnFlags_DefaultSort | ImGuiTableColumnFlags_PreferSortDescending,
                            70 * s, CC_Since);
    ImGui::TableSetupColumn("Bajada", trafficColumnFlags(), 85 * s, CC_Down);
    ImGui::TableSetupColumn("Subida", trafficColumnFlags(), 85 * s, CC_Up);
    ImGui::TableSetupColumn("Transferido", trafficColumnFlags(), 85 * s, CC_Bytes);
    const int signFlags = signaturesSupported() ? ImGuiTableColumnFlags_None : ImGuiTableColumnFlags_Disabled;
    ImGui::TableSetupColumn("Editor (firma)", signFlags, 170 * s, CC_Signer);
    ImGui::TableSetupColumn("Proceso padre", 0, 120 * s, CC_Parent);
    ImGui::TableSetupColumn("Ruta del ejecutable", 0, 420 * s, CC_Path);
    tableHeaders();
    if (takeSort(connSort_.col, connSort_.asc, connSort_.dirty)) sortConns();

    const double now = viewNow();
    ImGuiListClipper clipper;
    clipper.Begin(int(connRows_.size()));
    while (clipper.Step()) {
        for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
            const ConnRow& r = connRows_[size_t(i)];
            const LiveConn& lc = *r.lc;
            const Conn& c = lc.c;
            ImGui::TableNextRow();
            const int sev = std::max({r.host->vt.severity(), r.proc->vt.severity(), r.host->rep.severity});
            if (lc.st == LiveConn::St::New) ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, kRowNew);
            else if (lc.st == LiveConn::St::Closed) ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, kRowClosed);
            else if (sev == 2) ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, kRowMalicious);
            else if (r.ruled) ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, kRowRule);
            else if (sev == 1) ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, kRowSuspicious);
            ImGui::PushID(i);
            ImGui::TableSetColumnIndex(CC_Proto);
            if (lc.st == LiveConn::St::New) rowStripe(kRowNew);
            else if (lc.st == LiveConn::St::Closed) rowStripe(kRowClosed);
            else if (sev == 2) rowStripe(kRowMalicious);
            else if (r.ruled) rowStripe(kRowRule);
            const ConnKey key = keyOf(c);
            if (ImGui::Selectable("##row", hasSelConn_ && selConn_ == key,
                                  ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap |
                                      ImGuiSelectableFlags_AllowDoubleClick)) {
                selConn_ = key;
                hasSelConn_ = true;
                if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) showContent(c);
            }
            if (ImGui::BeginPopupContextItem("##ctx")) {
                connMenu(c, r.host->name, *r.proc);
                ImGui::EndPopup();
            }
            ImGui::SameLine(0, 0);
            pill(protoName(c.proto), protoColor(c.proto));
            if (ImGui::TableSetColumnIndex(CC_Proc)) {
                ImGui::TextUnformatted(c.pname.empty() ? "?" : c.pname.c_str());
                if (!r.proc->path.empty() && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal))
                    ImGui::SetTooltip("%s", r.proc->path.c_str());
                servicesSuffix(r.proc->d);
            }
            if (ImGui::TableSetColumnIndex(CC_Pid)) textRight(pidText(c.pid));
            if (ImGui::TableSetColumnIndex(CC_Local))
                ImGui::TextUnformatted(fmtAddr(c.lstr, c.lport, c.laddr.family == 6).c_str());
            if (ImGui::TableSetColumnIndex(CC_Remote)) {
                if (c.hasRemote()) ImGui::TextUnformatted(c.rstr.c_str());
                else textMuted("*");
            }
            if (ImGui::TableSetColumnIndex(CC_Port) && c.rport) textRightInt(c.rport);
            if (ImGui::TableSetColumnIndex(CC_Service)) ImGui::TextUnformatted(connService(c));
            if (ImGui::TableSetColumnIndex(CC_Host)) {
                const std::string& org = orgOf(r.host->rep, r.host->vt);
                if (!r.host->name.empty()) ImGui::TextColored(kLink, "%s", r.host->name.c_str());
                else if (!org.empty()) ImGui::TextColored(kMuted, "(%s)", org.c_str());  // organización propietaria
            }
            if (ImGui::TableSetColumnIndex(CC_State)) statusCell(c.status);
            if (ImGui::TableSetColumnIndex(CC_Scope) && c.hasRemote()) textMuted(scopeName(ipScope(c.raddr)));
            if (ImGui::TableSetColumnIndex(CC_Rep)) repCell(r.host->rep);
            if (ImGui::TableSetColumnIndex(CC_VtIp)) vtCell(r.host->vt, true);
            if (ImGui::TableSetColumnIndex(CC_VtProc)) vtCell(r.proc->vt, true);
            if (ImGui::TableSetColumnIndex(CC_Duration))
                textRight((lc.baseline ? ">= " : "") + fmtDuration(lc.age(now)));
            if (ImGui::TableSetColumnIndex(CC_Since)) ImGui::TextUnformatted(fmtClock(lc.firstSeen).c_str());
            trafficCells(CC_Down, lc.bytes);
            if (ImGui::TableSetColumnIndex(CC_Signer)) signCell(r.proc->d.sign);
            if (ImGui::TableSetColumnIndex(CC_Parent)) parentCell(r.proc->d);
            if (ImGui::TableSetColumnIndex(CC_Path)) {
                textMuted(r.proc->path.c_str());
                if (!r.proc->path.empty() && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal))
                    ImGui::SetTooltip("%s", r.proc->path.c_str());
            }
            ImGui::PopID();
        }
    }
    ImGui::EndTable();
}

void App::drawHosts() {
    const float avail = ImGui::GetContentRegionAvail().y;
    const float tableH = std::max(160 * scale, avail * 0.52f);
    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable | ImGuiTableFlags_Hideable |
                                  ImGuiTableFlags_Sortable | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersOuter |
                                  ImGuiTableFlags_BordersV | ImGuiTableFlags_ScrollX | ImGuiTableFlags_ScrollY |
                                  ImGuiTableFlags_SizingFixedFit;
    if (ImGui::BeginTable("hosts_v2", HC_Count, flags, ImVec2(0, tableH))) {
        const float s = scale;
        ImGui::TableSetupScrollFreeze(1, 1);
        ImGui::TableSetupColumn("IP", ImGuiTableColumnFlags_NoHide, 150 * s, HC_Ip);
        ImGui::TableSetupColumn("Host / Dominio", 0, 250 * s, HC_Host);
        ImGui::TableSetupColumn("Ámbito", 0, 65 * s, HC_Scope);
        ImGui::TableSetupColumn("Reputación", ImGuiTableColumnFlags_PreferSortDescending | repColumnFlags(), 90 * s, HC_Rep);
        ImGui::TableSetupColumn("VirusTotal", ImGuiTableColumnFlags_PreferSortDescending | vtColumnFlags(), 75 * s, HC_Vt);
        ImGui::TableSetupColumn("Organización", orgColumnFlags(), 190 * s, HC_Owner);
        ImGui::TableSetupColumn("País", orgColumnFlags(), 40 * s, HC_Country);
        ImGui::TableSetupColumn("Conexiones", ImGuiTableColumnFlags_DefaultSort | ImGuiTableColumnFlags_PreferSortDescending,
                                85 * s, HC_Total);
        ImGui::TableSetupColumn("Activas", ImGuiTableColumnFlags_PreferSortDescending, 60 * s, HC_Active);
        ImGui::TableSetupColumn("Conex./min", ImGuiTableColumnFlags_PreferSortDescending, 80 * s, HC_Rate);
        ImGui::TableSetupColumn("Bajada", trafficColumnFlags(), 85 * s, HC_Down);
        ImGui::TableSetupColumn("Subida", trafficColumnFlags(), 85 * s, HC_Up);
        ImGui::TableSetupColumn("Transferido", trafficColumnFlags(), 85 * s, HC_Bytes);
        ImGui::TableSetupColumn("Regularidad", ImGuiTableColumnFlags_PreferSortDescending, 110 * s, HC_Beacon);
        ImGui::TableSetupColumn("Procesos", 0, 200 * s, HC_Procs);
        ImGui::TableSetupColumn("Puertos", 0, 150 * s, HC_Ports);
        ImGui::TableSetupColumn("Primera vez", 0, 80 * s, HC_First);
        ImGui::TableSetupColumn("Última vez", ImGuiTableColumnFlags_PreferSortDescending, 80 * s, HC_LastSeen);
        ImGui::TableSetupColumn("Interv. medio", 0, 95 * s, HC_Avg);
        ImGui::TableSetupColumn("Últ. intervalo", 0, 95 * s, HC_Last);
        ImGui::TableSetupColumn("Interv. mín", 0, 85 * s, HC_Min);
        tableHeaders();
        if (takeSort(hostSort_.col, hostSort_.asc, hostSort_.dirty)) sortHosts();

        const double now = viewNow();
        ImGuiListClipper clipper;
        clipper.Begin(int(hostRows_.size()));
        while (clipper.Step()) {
            for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                const HostRow& r = hostRows_[size_t(i)];
                const HostStats& h = *r.h;
                ImGui::TableNextRow();
                const int sev = std::max(r.info->vt.severity(), r.info->rep.severity);
                if (sev == 2) ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, kRowMalicious);
                else if (sev == 1) ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, kRowSuspicious);
                ImGui::PushID(i);
                ImGui::TableSetColumnIndex(HC_Ip);
                if (sev == 2) rowStripe(kRowMalicious);
                else if (sev == 1) rowStripe(kRowSuspicious);
                if (ImGui::Selectable("##row", hasSelHost_ && selHost_ == h.ip,
                                      ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap |
                                          ImGuiSelectableFlags_AllowDoubleClick)) {
                    selHost_ = h.ip;
                    hasSelHost_ = true;
                    dirty_ = true;
                    if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) {
                        setFilter(h.ipStr);
                        pendingTab_ = 0;
                    }
                }
                if (ImGui::BeginPopupContextItem("##ctx")) {
                    if (ImGui::MenuItem("Copiar IP")) ImGui::SetClipboardText(h.ipStr.c_str());
                    if (!r.info->name.empty() && ImGui::MenuItem("Copiar host / dominio")) ImGui::SetClipboardText(r.info->name.c_str());
                    if (ImGui::MenuItem("Ver sus conexiones")) {
                        setFilter(h.ipStr);
                        pendingTab_ = 0;
                    }
                    if (ImGui::MenuItem("Buscar IP en ipinfo.io")) openInBrowser("https://ipinfo.io/" + h.ipStr);
                    if (h.scope == Scope::Public) ipIntelMenu(h.ipStr);
                    muteMenu(h.ipStr, *r.info);
                    blockMenu(ipBlock(h.ip), "Bloquear esta IP...");
                    ImGui::EndPopup();
                }
                ImGui::SameLine(0, 0);
                ImGui::TextUnformatted(h.ipStr.c_str());
                if (ImGui::TableSetColumnIndex(HC_Host)) ImGui::TextColored(kLink, "%s", r.info->name.c_str());
                if (ImGui::TableSetColumnIndex(HC_Scope)) textMuted(scopeName(h.scope));
                if (ImGui::TableSetColumnIndex(HC_Rep)) repCell(r.info->rep);
                if (ImGui::TableSetColumnIndex(HC_Vt)) vtCell(r.info->vt, true);
                if (ImGui::TableSetColumnIndex(HC_Owner)) ImGui::TextUnformatted(orgOf(r.info->rep, r.info->vt).c_str());
                if (ImGui::TableSetColumnIndex(HC_Country)) textMuted(countryOf(r.info->rep, r.info->vt).c_str());
                if (ImGui::TableSetColumnIndex(HC_Total)) textRightInt(h.total);
                if (ImGui::TableSetColumnIndex(HC_Active)) {
                    if (h.active) ImGui::PushStyleColor(ImGuiCol_Text, kGreen);
                    textRightInt(h.active);
                    if (h.active) ImGui::PopStyleColor();
                }
                if (ImGui::TableSetColumnIndex(HC_Rate)) textRightInt(h.ratePerMin(now));
                trafficCells(HC_Down, h.bytes);
                if (ImGui::TableSetColumnIndex(HC_Beacon)) beaconCell(h.beacon);
                if (ImGui::TableSetColumnIndex(HC_Avg)) textRight(fmtDuration(h.avgInterval()));
                if (ImGui::TableSetColumnIndex(HC_Last)) textRight(fmtDuration(h.lastInterval()));
                if (ImGui::TableSetColumnIndex(HC_Min)) textRight(fmtDuration(h.minInterval));
                if (ImGui::TableSetColumnIndex(HC_Procs)) ImGui::TextUnformatted(h.procsStr.c_str());
                if (ImGui::TableSetColumnIndex(HC_Ports)) textMuted(h.portsStr.c_str());
                if (ImGui::TableSetColumnIndex(HC_First)) ImGui::TextUnformatted(fmtClock(h.firstSeen).c_str());
                if (ImGui::TableSetColumnIndex(HC_LastSeen)) ImGui::TextUnformatted(fmtClock(h.lastSeen).c_str());
                ImGui::PopID();
            }
        }
        ImGui::EndTable();
    }

    const float leftW = ImGui::GetContentRegionAvail().x * 0.42f;
    ImGui::BeginChild("##bars", ImVec2(leftW, 0), ImGuiChildFlags_Border);
    drawHostBars();
    ImGui::EndChild();
    ImGui::SameLine();
    ImGui::BeginChild("##detail", ImVec2(0, 0), ImGuiChildFlags_Border);
    drawHostDetail();
    ImGui::EndChild();
}

void App::drawHostBars() {
    ImGui::AlignTextToFramePadding();
    sectionTitle("Top destinos");
    ImGui::SameLine();
    textMuted("por número de conexiones");
    ImGui::SameLine();
    {
        // chips alineados a la derecha del panel
        const ImGuiStyle& st = ImGui::GetStyle();
        const float w1 = ImGui::CalcTextSize("Agrupar por dominio").x, w2 = ImGui::CalcTextSize("Solo activos").x;
        const float chipsW = w1 + w2 + (14 * scale + st.FramePadding.x * 2) * 2 + st.ItemSpacing.x;
        const float x = ImGui::GetWindowContentRegionMax().x - chipsW;
        if (x > ImGui::GetCursorPosX()) ImGui::SetCursorPosX(x);
    }
    if (chip("Agrupar por dominio", &settings.groupByDomain, kAccent)) settingsChanged();
    ImGui::SameLine();
    if (chip("Solo activos", &settings.hostsOnlyActive, kGreen)) settingsChanged();
    const int n = int(barValues_.size());
    if (n == 0) {
        ImGui::TextDisabled("Todavía no hay conexiones con destino remoto.");
        return;
    }
    std::vector<const char*> labels;
    for (const auto& l : barLabels_) labels.push_back(l.c_str());
    ImPlot::PushStyleColor(ImPlotCol_FrameBg, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 0.0f);  // el panel ya tiene borde
    if (ImPlot::BeginPlot("##topbars", ImVec2(-1, -1),
                          ImPlotFlags_NoLegend | ImPlotFlags_NoMenus | ImPlotFlags_NoBoxSelect | ImPlotFlags_NoMouseText)) {
        ImPlot::SetupAxes(nullptr, nullptr, ImPlotAxisFlags_AutoFit | ImPlotAxisFlags_NoSideSwitch,
                          ImPlotAxisFlags_AutoFit | ImPlotAxisFlags_NoGridLines | ImPlotAxisFlags_NoSideSwitch);
        ImPlot::SetupAxisTicks(ImAxis_Y1, 0, double(n - 1), n, labels.data());
        double maxv = 1;
        for (double v : barValues_) maxv = std::max(maxv, v);
        ImPlot::SetupAxisLimits(ImAxis_X1, 0, maxv * 1.18, ImPlotCond_Always);
        ImPlot::SetNextFillStyle(kAccent, 0.85f);
        ImPlot::PlotBars("Conexiones", barValues_.data(), n, 0.68, 0, ImPlotBarsFlags_Horizontal);
        for (int i = 0; i < n; ++i) {
            char txt[24];
            std::snprintf(txt, sizeof txt, "%.0f", barValues_[size_t(i)]);
            ImPlot::PlotText(txt, barValues_[size_t(i)], i, ImVec2(ImGui::CalcTextSize(txt).x * 0.5f + 6, 0));
        }
        if (ImPlot::IsPlotHovered() && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
            const ImPlotPoint mp = ImPlot::GetPlotMousePos();
            const int idx = int(std::lround(mp.y));
            if (idx >= 0 && idx < n) {
                if (!barHosts_.empty()) {
                    selHost_ = barHosts_[size_t(idx)];
                    hasSelHost_ = true;
                    dirty_ = true;
                } else {
                    const std::string& label = barLabels_[size_t(idx)];  // "..." si se recortó
                    setFilter(label.compare(0, 3, "...") == 0 ? label.substr(3) : label);
                }
            }
        }
        ImPlot::EndPlot();
    }
    ImGui::PopStyleVar();
    ImPlot::PopStyleColor();
}

void App::drawHostDetail() {
    auto it = hasDetail_ ? tracker_.hosts.find(detailHost_) : tracker_.hosts.end();
    if (it == tracker_.hosts.end()) {
        ImGui::TextDisabled("Aquí aparecerá el detalle de cada host: tiempo entre peticiones,");
        ImGui::TextDisabled("procesos, puertos e historial de conexiones.");
        return;
    }
    const HostStats& h = it->second;
    const HostIntel& info = hostIntel(h.ip, h.ipStr);
    const std::string& name = info.name;
    ensureHostEventRows();

    // Cabecera en una sola línea: IP, ámbito y nombre.
    if (fonts.big) ImGui::PushFont(fonts.big);
    ImGui::TextUnformatted(h.ipStr.c_str());
    if (fonts.big) ImGui::PopFont();
    ImGui::SameLine();
    textMuted(scopeName(h.scope));
    if (!name.empty()) {
        ImGui::SameLine();
        ImGui::TextColored(kLink, "%s", name.c_str());
    }
    if (!hasSelHost_) {
        ImGui::SameLine();
        ImGui::TextDisabled("(el de más conexiones)");
    }

    // Reputación y organización en una línea.
    if (settings.reputation && h.scope == Scope::Public) {
        const RepResult& rep = info.rep;
        textMuted("Reputación:");
        ImGui::SameLine();
        repCell(rep);
        if (rep.severity > 0) {
            ImGui::SameLine();
            ImGui::TextColored(repColor(rep), "(%s)", rep.lists.c_str());
        }
        if (!rep.org.empty()) {
            ImGui::SameLine();
            ImGui::TextColored(kMuted, "  AS%s %s", rep.asn.c_str(), rep.org.c_str());
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("AbuseIPDB")) openInBrowser("https://www.abuseipdb.com/check/" + h.ipStr);
    }

    // Veredicto de VirusTotal en una línea, solo si está activado.
    if (vtActive() && h.scope == Scope::Public) {
        const VtResult& vt = info.vt;
        textMuted("VirusTotal:");
        ImGui::SameLine();
        if (vt.st == VtResult::St::Done) {
            ImGui::TextColored(vtColor(vt), "%s %d/%d", vt.verdict(), vt.malicious, vt.total());
            if (!vt.owner.empty()) {
                ImGui::SameLine();
                ImGui::TextColored(kMuted, "%s %s", vt.owner.c_str(), vt.country.c_str());
            }
        } else {
            vtCell(vt);
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("Abrir en VirusTotal"))
            openInBrowser("https://www.virustotal.com/gui/ip-address/" + h.ipStr);
    }

    char histLabel[32];
    std::snprintf(histLabel, sizeof histLabel, "Historial (%zu)###hist", hostEventRows_.size());
    if (!ImGui::BeginTabBar("##detailtabs")) return;
    if (ImGui::BeginTabItem("Resumen")) {
        // Izquierda: estadísticas compactas. Derecha: histograma con todo el alto disponible.
        if (ImGui::BeginTable("##detailsplit", 2, ImGuiTableFlags_SizingStretchProp)) {
            ImGui::TableSetupColumn("datos", ImGuiTableColumnFlags_WidthStretch, 1.0f);
            ImGui::TableSetupColumn("grafica", ImGuiTableColumnFlags_WidthStretch, 1.15f);
            ImGui::TableNextColumn();
            if (ImGui::BeginTable("##hstats", 2, ImGuiTableFlags_None)) {
                ImGui::TableSetupColumn("k", ImGuiTableColumnFlags_WidthFixed, ImGui::CalcTextSize("Último intervalo").x);
                ImGui::TableSetupColumn("v", ImGuiTableColumnFlags_WidthStretch);
                auto row = [](const char* label, const std::string& value) {
                    ImGui::TableNextColumn();
                    textMuted(label);
                    ImGui::TableNextColumn();
                    ImGui::TextUnformatted(value.c_str());
                };
                row("Conexiones", std::to_string(h.total) + "   (" + std::to_string(h.active) + " activas)");
                row("Último minuto", std::to_string(h.ratePerMin(viewNow())) + " conexiones");
                row("Intervalo medio", fmtDuration(h.avgInterval()));
                row("Último intervalo", fmtDuration(h.lastInterval()));
                row("Mín. / máx.", fmtDuration(h.minInterval) + " / " + fmtDuration(h.maxInterval));
                row("Regularidad", h.beacon.score < 0 ? "faltan datos" : beaconText(h.beacon) + (h.beacon.periodic() ? "  (periódico)" : ""));
                row("Primera / última", fmtClock(h.firstSeen) + " / " + fmtClock(h.lastSeen));
                row("Procesos", h.procsStr);
                if (ImGui::IsItemHovered() && !h.procsStr.empty()) ImGui::SetTooltip("%s", h.procsStr.c_str());
                row("Puertos", h.portsStr);
                if (ImGui::IsItemHovered() && !h.portsStr.empty()) ImGui::SetTooltip("%s", h.portsStr.c_str());
                ImGui::EndTable();
            }
            ImGui::TableNextColumn();
            const float plotH = std::max(110 * scale, ImGui::GetContentRegionAvail().y - ImGui::GetStyle().ItemSpacing.y);
            if (h.intervals.size() >= 2) {
                static std::vector<double> data;
                data.assign(h.intervals.begin(), h.intervals.end());
                ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 0.0f);
                if (ImPlot::BeginPlot("Tiempo entre peticiones", ImVec2(-1, plotH),
                                      ImPlotFlags_NoLegend | ImPlotFlags_NoMenus)) {
                    ImPlot::SetupAxes("segundos", nullptr, ImPlotAxisFlags_AutoFit, ImPlotAxisFlags_AutoFit);
                    ImPlot::SetNextFillStyle(kViolet, 0.8f);
                    ImPlot::PlotHistogram("Intervalos", data.data(), int(data.size()), ImPlotBin_Sturges);
                    ImPlot::EndPlot();
                }
                ImGui::PopStyleVar();
            } else {
                ImGui::TextDisabled("Aún no hay suficientes conexiones nuevas");
                ImGui::TextDisabled("a este host para calcular intervalos.");
            }
            ImGui::EndTable();
        }
        ImGui::EndTabItem();
    }
    if (ImGui::BeginTabItem(histLabel)) {
        drawEventsTable("##hostevents", hostEventRows_, true);
        ImGui::EndTabItem();
    }
    ImGui::EndTabBar();
}

void App::drawProcesses() {
    if (chip("Solo con conexiones activas", &settings.procsOnlyActive, kGreen)) settingsChanged();
    ImGui::SameLine();
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("Doble clic: ver sus conexiones  \xC2\xB7  Clic derecho: ficha del proceso y más opciones");
    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable | ImGuiTableFlags_Hideable |
                                  ImGuiTableFlags_Sortable | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersOuter |
                                  ImGuiTableFlags_BordersV | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
    if (!ImGui::BeginTable("procs", PC_Count, flags)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Proceso", ImGuiTableColumnFlags_NoHide, 3.0f, PC_Name);
    ImGui::TableSetupColumn("PID", 0, 1.0f, PC_Pid);
    ImGui::TableSetupColumn("Editor (firma)", signaturesSupported() ? ImGuiTableColumnFlags_None : ImGuiTableColumnFlags_Disabled,
                            2.2f, PC_Signer);
    ImGui::TableSetupColumn("Proceso padre", 0, 1.6f, PC_Parent);
    ImGui::TableSetupColumn("VirusTotal", ImGuiTableColumnFlags_PreferSortDescending | vtColumnFlags(), 1.1f, PC_Vt);
    ImGui::TableSetupColumn("Bajada", trafficColumnFlags(), 1.1f, PC_Down);
    ImGui::TableSetupColumn("Subida", trafficColumnFlags(), 1.1f, PC_Up);
    ImGui::TableSetupColumn("Transferido", trafficColumnFlags(), 1.1f, PC_Bytes);
    ImGui::TableSetupColumn("TCP activas", ImGuiTableColumnFlags_PreferSortDescending, 1.2f, PC_Tcp);
    ImGui::TableSetupColumn("UDP activos", ImGuiTableColumnFlags_PreferSortDescending, 1.2f, PC_Udp);
    ImGui::TableSetupColumn("En escucha", ImGuiTableColumnFlags_PreferSortDescending, 1.1f, PC_Listen);
    ImGui::TableSetupColumn("Conexiones abiertas",
                            ImGuiTableColumnFlags_DefaultSort | ImGuiTableColumnFlags_PreferSortDescending, 1.5f, PC_Total);
    ImGui::TableSetupColumn("Hosts únicos", ImGuiTableColumnFlags_PreferSortDescending, 1.2f, PC_Hosts);
    ImGui::TableSetupColumn("Última actividad", ImGuiTableColumnFlags_PreferSortDescending, 1.3f, PC_Last);
    ImGui::TableSetupColumn("Ruta del ejecutable", 0, 5.0f, PC_Path);
    tableHeaders();
    if (takeSort(procSort_.col, procSort_.asc, procSort_.dirty)) sortProcs();

    ImGuiListClipper clipper;
    clipper.Begin(int(procRows_.size()));
    while (clipper.Step()) {
        for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
            const ProcRow& row = procRows_[size_t(i)];
            const ProcStats& p = *row.p;
            const std::string name = p.name.empty() ? "(desconocido)" : p.name;
            ImGui::TableNextRow();
            if (row.info->vt.severity() == 2) ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, kRowMalicious);
            else if (row.info->vt.severity() == 1) ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, kRowSuspicious);
            ImGui::PushID(i);
            ImGui::TableSetColumnIndex(PC_Name);
            if (ImGui::Selectable("##row", false,
                                  ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap |
                                      ImGuiSelectableFlags_AllowDoubleClick) &&
                ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) {
                setFilter(p.name.empty() ? "pid:" + pidText(p.pid) : quoteTerm(p.name));
                pendingTab_ = 0;
            }
            if (ImGui::BeginPopupContextItem("##ctx")) {
                if (p.pid > 0 && ImGui::MenuItem("Ficha del proceso...")) openProcCard(p.pid, p.name);
                if (canLogKeys(row.info->path) && ImGui::MenuItem("Abrir otra vez registrando sus claves TLS...")) askLaunch(row.info->path);
                if (ImGui::MenuItem("Ver sus conexiones")) {
                    setFilter(p.name.empty() ? "pid:" + pidText(p.pid) : quoteTerm(p.name));
                    pendingTab_ = 0;
                }
                if (ImGui::MenuItem("Copiar nombre")) ImGui::SetClipboardText(name.c_str());
                vtProcMenu(p.pid, p.name, row.info->vt, row.info->path);
                if (p.pid > 4) blockMenu({true, row.info->path}, "Bloquear este programa...");
                if (p.pid > 4 && ImGui::MenuItem("Terminar proceso...")) requestKill(p.pid, p.name);
                ImGui::EndPopup();
            }
            ImGui::SameLine(0, 0);
            ImGui::TextUnformatted(name.c_str());
            servicesSuffix(row.info->d);
            if (ImGui::TableSetColumnIndex(PC_Pid)) textRight(pidText(p.pid));
            trafficCells(PC_Down, p.bytes);
            if (ImGui::TableSetColumnIndex(PC_Signer)) signCell(row.info->d.sign);
            if (ImGui::TableSetColumnIndex(PC_Parent)) parentCell(row.info->d);
            if (ImGui::TableSetColumnIndex(PC_Vt)) vtCell(row.info->vt, true);
            if (ImGui::TableSetColumnIndex(PC_Path)) textMuted(row.info->path.c_str());
            if (ImGui::TableSetColumnIndex(PC_Tcp)) {
                ImGui::PushStyleColor(ImGuiCol_Text, p.activeTcp ? kTcp : kMuted);
                textRightInt(p.activeTcp);
                ImGui::PopStyleColor();
            }
            if (ImGui::TableSetColumnIndex(PC_Udp)) {
                ImGui::PushStyleColor(ImGuiCol_Text, p.activeUdp ? kUdp : kMuted);
                textRightInt(p.activeUdp);
                ImGui::PopStyleColor();
            }
            if (ImGui::TableSetColumnIndex(PC_Listen)) textRightInt(p.listening);
            if (ImGui::TableSetColumnIndex(PC_Total)) textRightInt(p.total);
            if (ImGui::TableSetColumnIndex(PC_Hosts)) textRightInt(static_cast<long long>(p.hosts.size()));
            if (ImGui::TableSetColumnIndex(PC_Last)) textRight(fmtClock(p.lastSeen));
            ImGui::PopID();
        }
    }
    ImGui::EndTable();
}

void App::drawActivity() {
    // Selector segmentado de la ventana de tiempo.
    ImGui::AlignTextToFramePadding();
    textMuted("Ventana de tiempo");
    ImGui::SameLine();
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(2 * scale, ImGui::GetStyle().ItemSpacing.y));
    for (int i = 0; i < 4; ++i) {
        const bool sel = settings.spanIndex == i;
        if (sel) {
            ImGui::PushStyleColor(ImGuiCol_Button, withAlpha(kAccent, 0.20f));
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, withAlpha(kAccent, 0.28f));
            ImGui::PushStyleColor(ImGuiCol_Border, withAlpha(kAccent, 0.55f));
        }
        if (ImGui::Button(kSpanNames[i], ImVec2(64 * scale, 0)) && !sel) {
            settings.spanIndex = i;
            ImGui::MarkIniSettingsDirty();
        }
        if (sel) ImGui::PopStyleColor(3);
        if (i < 3) ImGui::SameLine();
    }
    ImGui::PopStyleVar();
    const double now = viewNow();
    const double span = kSpans[settings.spanIndex];
    if (seriesTs_ != lastPollTs_ || seriesSpan_ != settings.spanIndex) {
        series_ = buildSeries(tracker_.timeline, now - span, now, 900);
        seriesTs_ = lastPollTs_;
        seriesSpan_ = settings.spanIndex;
    }
    const std::vector<double>& ts = series_.ts;
    const int n = int(ts.size());
    const float plotH = std::max(170 * scale, ImGui::GetContentRegionAvail().y * 0.36f);

    auto plot = [&](const char* title, const std::vector<double>& a, const std::vector<double>& b, double maxv) {
        const double ymax = std::max(1.0, maxv);
        ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 0.0f);  // el panel ya tiene borde
        if (ImPlot::BeginPlot(title, ImVec2(-1, -1), ImPlotFlags_NoMenus | ImPlotFlags_NoBoxSelect)) {
            ImPlot::SetupAxes(nullptr, nullptr, ImPlotAxisFlags_NoHighlight, ImPlotAxisFlags_NoHighlight);
            ImPlot::SetupAxisScale(ImAxis_X1, ImPlotScale_Time);
            ImPlot::SetupAxisLimits(ImAxis_X1, now - span, now, ImPlotCond_Always);
            ImPlot::SetupAxisLimits(ImAxis_Y1, 0, ymax * 1.15, ImPlotCond_Always);
            ImPlot::SetupLegend(ImPlotLocation_NorthWest);
            if (n > 0) {
                ImPlot::SetNextFillStyle(kTcp, 0.18f);
                ImPlot::PlotShaded("TCP", ts.data(), a.data(), n);
                ImPlot::SetNextLineStyle(kTcp, 2.0f);
                ImPlot::PlotLine("TCP", ts.data(), a.data(), n);
                ImPlot::SetNextFillStyle(kUdp, 0.18f);
                ImPlot::PlotShaded("UDP", ts.data(), b.data(), n);
                ImPlot::SetNextLineStyle(kUdp, 2.0f);
                ImPlot::PlotLine("UDP", ts.data(), b.data(), n);
            }
            ImPlot::EndPlot();
        }
        ImGui::PopStyleVar();
    };

    if (ImGui::BeginTable("##plots", 2, ImGuiTableFlags_SizingStretchSame)) {
        ImGui::TableNextColumn();
        ImGui::BeginChild("##p1", ImVec2(0, plotH), ImGuiChildFlags_Border, ImGuiWindowFlags_NoScrollbar);
        plot("Nuevas conexiones por segundo", series_.rateTcp, series_.rateUdp, series_.maxRate);
        ImGui::EndChild();
        ImGui::TableNextColumn();
        ImGui::BeginChild("##p2", ImVec2(0, plotH), ImGuiChildFlags_Border, ImGuiWindowFlags_NoScrollbar);
        plot("Conexiones activas", series_.activeTcp, series_.activeUdp, series_.maxActive);
        ImGui::EndChild();
        ImGui::EndTable();
    }
    ensureEventRows();
    sectionTitle("Registro de eventos");
    ImGui::SameLine();
    ImGui::TextDisabled("%zu eventos, los más recientes primero  \xC2\xB7  usa el filtro de arriba", eventRows_.size());
    drawEventsTable("##events", eventRows_, false);
}

void App::editRule(int index, const Rule& r) {
    ruleIndex_ = index;
    ruleEdit_ = r;
    std::snprintf(ruleName_, sizeof ruleName_, "%s", r.name.c_str());
    std::snprintf(ruleText_, sizeof ruleText_, "%s", r.text.c_str());
    ruleRequested_ = true;
}

// Menú junto al filtro: aplicar un filtro guardado o guardar el actual.
void App::drawFiltersButton() {
    if (ImGui::Button("Filtros")) ImGui::OpenPopup("##filters");
    ImGui::SetItemTooltip("Filtros guardados y reglas de aviso");
    if (!ImGui::BeginPopup("##filters")) return;
    if (settings.rules.empty()) ImGui::TextDisabled("Todavía no hay filtros guardados");
    for (size_t i = 0; i < settings.rules.size(); ++i) {
        const Rule& r = settings.rules[i];
        ImGui::PushID(int(i));
        if (ImGui::MenuItem(r.name.c_str(), r.name == r.text ? nullptr : r.text.c_str())) setFilter(r.text);
        ImGui::PopID();
    }
    ImGui::Separator();
    if (ImGui::MenuItem("Guardar el filtro actual...", nullptr, false, !query_.empty())) {
        Rule r;
        r.action = Rule::Action::Saved;
        r.text = filter_;
        editRule(-1, r);
    }
    if (ImGui::MenuItem("Administrar reglas", "Ctrl+5")) pendingTab_ = 4;
    ImGui::EndPopup();
}

void App::drawRules() {
    auto actionColor = [](Rule::Action a) {
        return a == Rule::Action::Alert ? kViolet : a == Rule::Action::Mute ? kMuted : kAccent;
    };
    if (ImGui::Button("Nueva regla...")) editRule(-1, Rule{});
    ImGui::SameLine();
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("Una regla es un filtro con nombre que puede avisarte cuando aparece una conexión que lo cumple");
    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersOuter |
                                  ImGuiTableFlags_BordersV | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
    int remove = -1;
    if (ImGui::BeginTable("rules", 5, flags, ImVec2(0, ImGui::GetContentRegionAvail().y * 0.4f))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Activa", 0, 0.4f);
        ImGui::TableSetupColumn("Acción", 0, 0.7f);
        ImGui::TableSetupColumn("Nombre", 0, 2.0f);
        ImGui::TableSetupColumn("Filtro", 0, 4.0f);
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_NoResize, 1.6f);
        tableHeaders();
        for (size_t i = 0; i < settings.rules.size(); ++i) {
            Rule& r = settings.rules[i];
            ImGui::TableNextRow();
            ImGui::PushID(int(i));
            ImGui::TableNextColumn();
            if (r.action != Rule::Action::Saved && ImGui::Checkbox("##on", &r.enabled)) settingsChanged();
            ImGui::TableNextColumn();
            ImGui::AlignTextToFramePadding();
            ImGui::TextColored(actionColor(r.action), "%s", ruleActionName(r.action));
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(r.name.c_str());
            ImGui::TableNextColumn();
            textMuted(r.text.c_str());
            ImGui::TableNextColumn();
            if (ImGui::SmallButton("Aplicar")) {
                setFilter(r.text);
                pendingTab_ = 0;
            }
            ImGui::SetItemTooltip("Usar como filtro en Conexiones");
            ImGui::SameLine();
            if (ImGui::SmallButton("Editar")) editRule(int(i), r);
            ImGui::SameLine();
            if (ImGui::SmallButton("Eliminar")) remove = int(i);
            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    if (settings.rules.empty()) {
        // Ejemplos para empezar: se abren en el editor, no se crean solos.
        ImGui::AlignTextToFramePadding();
        textMuted("Ejemplos:");
        struct Example { const char* name; const char* text; };
        static const Example kExamples[] = {
            {"PowerShell se conecta a Internet", "proc:powershell pública"},
            {"Programa sin firmar en AppData", "firma:\"sin firmar\" ruta:appdata pública"},
            {"Conexión periódica sin firma", "periodico firma:\"sin firmar\""},
            {"Escritorio remoto", "puerto:3389"},
        };
        for (const Example& e : kExamples) {
            if (!signaturesSupported() && std::strstr(e.text, "firma:")) continue;
            ImGui::SameLine();
            if (ImGui::SmallButton(e.name)) {
                Rule r;
                r.name = e.name;
                r.text = e.text;
                editRule(-1, r);
            }
        }
    }
    if (remove >= 0) {
        settings.rules.erase(settings.rules.begin() + remove);
        settingsChanged();
    }

    ImGui::Dummy(ImVec2(0, 4 * scale));
    ImGui::AlignTextToFramePadding();
    sectionTitle("Alertas de esta sesión");
    ImGui::SameLine();
    ImGui::TextDisabled("doble clic para ver sus conexiones");
    if (!alertLog_.empty()) {
        ImGui::SameLine();
        if (ImGui::SmallButton("Vaciar")) alertLog_.clear();
    }
    if (!ImGui::BeginTable("alerts", 3, flags)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Hora", 0, 0.6f);
    ImGui::TableSetupColumn("Motivo", 0, 2.0f);
    ImGui::TableSetupColumn("Detalle", 0, 6.0f);
    tableHeaders();
    ImGuiListClipper clipper;
    clipper.Begin(int(alertLog_.size()));
    while (clipper.Step()) {
        for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
            const AlertEntry& e = alertLog_[size_t(i)];
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::PushID(i);
            if (ImGui::Selectable("##row", false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick) &&
                ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) {
                setFilter(e.filter);
                pendingTab_ = 0;
            }
            ImGui::PopID();
            ImGui::SameLine(0, 0);
            ImGui::TextUnformatted(fmtClock(e.ts).c_str());
            ImGui::TableNextColumn();
            ImGui::TextColored(e.malicious ? kVtBad : kViolet, "%s", e.source.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(e.text.c_str());
        }
    }
    ImGui::EndTable();
}

void App::drawHistory() {
    const double now = nowSeconds();
    if (!histLoaded_ || now - histQueried_ > 15 || now < histQueried_) {
        if (settings.history) flushHistory();
        queryHistory();
    }
    if (histStale_) rebuildHistory();
    const History::Status st = history_.status();

    if (chip("Guardar historial", &settings.history, kGreen)) {
        history_.configure(settings.history, settings.historyDays);
        if (!settings.history) histPending_.clear();
        histQueried_ = 0;
        settingsChanged();
    }
    ImGui::SetItemTooltip("Guarda en este equipo a qué se conecta cada programa. Nada sale de él.");
    ImGui::SameLine();
    static const int kDays[] = {7, 30, 90, 365};
    char preview[40];
    std::snprintf(preview, sizeof preview, "Conservar %d días", settings.historyDays);
    ImGui::SetNextItemWidth(170 * scale);
    if (ImGui::BeginCombo("##days", preview)) {
        for (int d : kDays) {
            char item[24];
            std::snprintf(item, sizeof item, "%d días", d);
            if (ImGui::Selectable(item, d == settings.historyDays)) {
                settings.historyDays = d;
                history_.configure(settings.history, d);
                histQueried_ = 0;
                settingsChanged();
            }
        }
        ImGui::EndCombo();
    }
    ImGui::SetItemTooltip("Lo más antiguo se borra solo. Al reducirlo, lo que sobra se elimina enseguida.");
    ImGui::SameLine();
    if (chip("Avisar de países nuevos", &settings.newCountry, kViolet)) settingsChanged();
    ImGui::SetItemTooltip("Avisa cuando un programa habla con un país con el que no lo había hecho.\n"
                          "Empieza un día después de ver el programa por primera vez. El país es el de registro\n"
                          "de la red, según Team Cymru; no siempre es donde está el servidor.");
    ImGui::SameLine();
    vSeparator();
    ImGui::SameLine();
    static const char* kRangeNames[] = {"24 horas", "7 días", "30 días", "Todo"};
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(2 * scale, ImGui::GetStyle().ItemSpacing.y));
    for (int i = 0; i < 4; ++i) {
        const bool sel = settings.historyRange == i;
        if (sel) ImGui::PushStyleColor(ImGuiCol_Button, withAlpha(kAccent, 0.22f));
        if (ImGui::Button(kRangeNames[i], ImVec2(76 * scale, 0)) && !sel) {
            settings.historyRange = i;
            histQueried_ = 0;
            ImGui::MarkIniSettingsDirty();
        }
        if (sel) ImGui::PopStyleColor();
        ImGui::SameLine();
    }
    ImGui::PopStyleVar();
    ImGui::Dummy(ImVec2(4 * scale, 0));
    ImGui::SameLine();
    ImGui::BeginDisabled(!st.exists);
    if (ImGui::Button("Vaciar...")) histClearRequested_ = true;
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::AlignTextToFramePadding();
    if (!st.error.empty()) ImGui::TextColored(kRed, "Error del historial: %s", st.error.c_str());
    else if (st.exists)
        ImGui::TextDisabled("%zu destinos%s  \xC2\xB7  %s en disco", histRows_.size(),
                            histTruncated_ ? " (solo los más recientes)" : "", fmtBytes(double(st.bytes)).c_str());

    if (histClearRequested_) {
        ImGui::OpenPopup("Vaciar historial");
        histClearRequested_ = false;
    }
    if (ImGui::BeginPopupModal("Vaciar historial", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::TextUnformatted("¿Borrar todo el historial guardado?");
        textMuted("No se puede deshacer.");
        ImGui::Spacing();
        ImGui::PushStyleColor(ImGuiCol_Button, withAlpha(kRed, 0.75f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, kRed);
        if (ImGui::Button("Borrar", ImVec2(120 * scale, 0))) {
            histPending_.clear();
            history_.clear();
            ImGui::CloseCurrentPopup();
        }
        ImGui::PopStyleColor(2);
        ImGui::SameLine();
        if (ImGui::Button("Cancelar", ImVec2(120 * scale, 0)) || ImGui::IsKeyPressed(ImGuiKey_Escape))
            ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }

    if (!st.exists && !settings.history) {
        ImGui::Dummy(ImVec2(0, 12 * scale));
        ImGui::TextUnformatted("El historial está desactivado.");
        ImGui::TextDisabled("Actívalo para saber después a qué se conectó cada programa, aunque no estuvieras mirando.");
        ImGui::TextDisabled("Se guarda solo en este equipo, un resumen por hora de cada programa y destino (sin contenido ni páginas),");
        ImGui::TextDisabled("y se borra solo al cumplir el plazo. Quien use tu cuenta de este equipo podría leerlo.");
        ImGui::TextDisabled("Solo se anota mientras NetAnalyzer está abierto, aunque esté minimizado.");
        return;
    }
    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable | ImGuiTableFlags_Hideable |
                                  ImGuiTableFlags_Sortable | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersOuter |
                                  ImGuiTableFlags_BordersV | ImGuiTableFlags_ScrollX | ImGuiTableFlags_ScrollY |
                                  ImGuiTableFlags_SizingFixedFit;
    if (!ImGui::BeginTable("history", YC_Count, flags)) return;
    const float s = scale;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Última vez", ImGuiTableColumnFlags_NoHide | ImGuiTableColumnFlags_DefaultSort |
                                              ImGuiTableColumnFlags_PreferSortDescending, 130 * s, YC_Last);
    ImGui::TableSetupColumn("Primera vez", 0, 130 * s, YC_First);
    ImGui::TableSetupColumn("Proceso", 0, 170 * s, YC_Proc);
    ImGui::TableSetupColumn("IP remota", 0, 140 * s, YC_Ip);
    ImGui::TableSetupColumn("Puerto", 0, 90 * s, YC_Port);
    ImGui::TableSetupColumn("Host / Dominio", 0, 250 * s, YC_Host);
    ImGui::TableSetupColumn("Organización", 0, 220 * s, YC_Org);
    ImGui::TableSetupColumn("País", 0, 40 * s, YC_Country);
    ImGui::TableSetupColumn("Conexiones", ImGuiTableColumnFlags_PreferSortDescending, 85 * s, YC_Total);
    const int byteFlags = ImGuiTableColumnFlags_PreferSortDescending |
                          (histHasBytes_ ? ImGuiTableColumnFlags_None : ImGuiTableColumnFlags_Disabled);
    ImGui::TableSetupColumn("Recibido", byteFlags, 80 * s, YC_In);
    ImGui::TableSetupColumn("Enviado", byteFlags, 80 * s, YC_Out);
    ImGui::TableSetupColumn("Ruta del ejecutable", 0, 420 * s, YC_Path);
    tableHeaders();
    if (takeSort(histSort_.col, histSort_.asc, histSort_.dirty)) {
        std::stable_sort(histRows_.begin(), histRows_.end(), [this](const HistoryRow* a, const HistoryRow* b) {
            int c = 0;
            switch (histSort_.col) {
                case YC_Last: c = cmp3(a->last, b->last); break;
                case YC_First: c = cmp3(a->first, b->first); break;
                case YC_Proc: c = cmpStrI(a->proc, b->proc); break;
                case YC_Ip: c = cmpStrI(a->ip, b->ip); break;
                case YC_Port: c = cmp3(a->port, b->port); break;
                case YC_Host: c = cmpStrI(a->host, b->host); break;
                case YC_Org: c = cmpStrI(a->org, b->org); break;
                case YC_Country: c = cmpStrI(a->country, b->country); break;
                case YC_Total: c = cmp3(a->count, b->count); break;
                case YC_In: c = cmp3(a->in, b->in); break;
                case YC_Out: c = cmp3(a->out, b->out); break;
                case YC_Path: c = cmpStrI(a->path, b->path); break;
            }
            return histSort_.asc ? c < 0 : c > 0;
        });
    }
    ImGuiListClipper clipper;
    clipper.Begin(int(histRows_.size()));
    std::string newFilter;  // se aplica al final: cambiarlo rehace histRows_
    while (clipper.Step()) {
        for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
            const HistoryRow& h = *histRows_[size_t(i)];
            ImGui::TableNextRow();
            ImGui::PushID(i);
            ImGui::TableSetColumnIndex(YC_Last);
            ImGui::Selectable("##row", false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap);
            if (ImGui::BeginPopupContextItem("##ctx")) {
                if (ImGui::MenuItem("Copiar IP")) ImGui::SetClipboardText(h.ip.c_str());
                if (!h.host.empty() && ImGui::MenuItem("Copiar host / dominio")) ImGui::SetClipboardText(h.host.c_str());
                if (ImGui::MenuItem("Filtrar por esta IP")) newFilter = "ip:=" + h.ip;
                if (!h.proc.empty() && ImGui::MenuItem("Filtrar por este proceso")) newFilter = "proc:=" + quoteTerm(h.proc);
                if (ImGui::MenuItem("Buscar IP en ipinfo.io")) openInBrowser("https://ipinfo.io/" + h.ip);
                ImGui::EndPopup();
            }
            ImGui::SameLine(0, 0);
            ImGui::TextUnformatted(fmtDateTime(h.last).c_str());
            if (ImGui::TableSetColumnIndex(YC_First)) textMuted(fmtDateTime(h.first).c_str());
            if (ImGui::TableSetColumnIndex(YC_Proc)) ImGui::TextUnformatted(h.proc.empty() ? "?" : h.proc.c_str());
            if (ImGui::TableSetColumnIndex(YC_Ip)) ImGui::TextUnformatted(h.ip.c_str());
            if (ImGui::TableSetColumnIndex(YC_Port)) ImGui::Text("%s %d", protoName(h.proto), h.port);
            if (ImGui::TableSetColumnIndex(YC_Host)) ImGui::TextColored(kLink, "%s", h.host.c_str());
            if (ImGui::TableSetColumnIndex(YC_Org)) ImGui::TextUnformatted(h.org.c_str());
            if (ImGui::TableSetColumnIndex(YC_Country)) textMuted(h.country.c_str());
            if (ImGui::TableSetColumnIndex(YC_Total)) textRightInt(h.count);
            if (ImGui::TableSetColumnIndex(YC_In) && h.in) textRight(fmtBytes(double(h.in)));
            if (ImGui::TableSetColumnIndex(YC_Out) && h.out) textRight(fmtBytes(double(h.out)));
            if (ImGui::TableSetColumnIndex(YC_Path)) textMuted(h.path.c_str());
            ImGui::PopID();
        }
    }
    ImGui::EndTable();
    if (!newFilter.empty()) setFilter(newFilter);
}

void App::drawRuleEditor() {
    if (ruleRequested_) {
        ImGui::OpenPopup("Regla");
        ruleRequested_ = false;
    }
    ImGui::SetNextWindowSize(ImVec2(640 * scale, 0));
    if (!ImGui::BeginPopupModal("Regla", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) return;
    const float labelW = 90 * scale;
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Nombre");
    ImGui::SameLine(labelW);
    ImGui::SetNextItemWidth(-1);
    if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
    ImGui::InputTextWithHint("##name", "Opcional: si se deja vacío se usa el filtro", ruleName_, sizeof ruleName_);
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Filtro");
    ImGui::SameLine(labelW);
    ImGui::SetNextItemWidth(-1);
    ImGui::InputTextWithHint("##text", "proc:powershell -org:microsoft", ruleText_, sizeof ruleText_);
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Acción");
    int action = int(ruleEdit_.action);
    ImGui::SameLine(labelW);
    ImGui::RadioButton("Avisar", &action, int(Rule::Action::Alert));
    ImGui::SameLine();
    ImGui::RadioButton("Silenciar alertas", &action, int(Rule::Action::Mute));
    ImGui::SameLine();
    ImGui::RadioButton("Solo guardar el filtro", &action, int(Rule::Action::Saved));
    ruleEdit_.action = Rule::Action(action);
    static const char* kHelp[] = {
        "Aparece en el menú Filtros, junto al cuadro de búsqueda. No avisa de nada.",
        "Avisa una vez por cada programa y destino que la cumplan, y marca sus conexiones en violeta.",
        "Lo que la cumpla no genera avisos ni cuenta como alerta. Las filas maliciosas se siguen viendo en rojo."};
    ImGui::TextDisabled("%s", kHelp[action]);

    ruleEdit_.name = ruleName_;
    ruleEdit_.text = ruleText_;
    const bool valid = ruleEdit_.prepare();
    if (valid) {
        int n = 0;
        static const HostIntel kNoHost;
        for (const auto& [k, lc] : tracker_.live) {
            const Conn& c = lc.c;
            fillConn(c, c.hasRemote() ? hostIntel(c.raddr, c.rstr) : kNoHost, procIntel(c.pid, c.pname));
            n += ruleEdit_.filter.match(hay_);
        }
        ImGui::Text("Ahora mismo la cumplen %d de %zu conexiones.", n, tracker_.live.size());
    } else {
        ImGui::TextColored(kVtWarn, "Escribe un filtro: vacío se aplicaría a todas las conexiones.");
    }
    ImGui::Separator();
    ImGui::BeginDisabled(!valid);
    if (ImGui::Button("Guardar", ImVec2(120 * scale, 0))) {
        if (ruleIndex_ >= 0 && size_t(ruleIndex_) < settings.rules.size()) settings.rules[size_t(ruleIndex_)] = ruleEdit_;
        else settings.rules.push_back(ruleEdit_);
        settingsChanged();
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (ImGui::Button("Cancelar", ImVec2(120 * scale, 0)) || ImGui::IsKeyPressed(ImGuiKey_Escape))
        ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

void App::drawEventsTable(const char* id, const std::vector<EventRow>& rows, bool compact) {
    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_Hideable | ImGuiTableFlags_RowBg |
                                  ImGuiTableFlags_BordersOuter | ImGuiTableFlags_BordersV | ImGuiTableFlags_ScrollY |
                                  ImGuiTableFlags_SizingStretchProp;
    const int cols = compact ? 6 : 9;
    if (!ImGui::BeginTable(id, cols, flags)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Hora", 0, 1.2f);
    ImGui::TableSetupColumn("Evento", 0, 0.9f);
    ImGui::TableSetupColumn("Proto", 0, 0.6f);
    ImGui::TableSetupColumn("Proceso", 0, 1.6f);
    if (compact) {
        ImGui::TableSetupColumn("Puerto", 0, 0.8f);
    } else {
        ImGui::TableSetupColumn("PID", 0, 0.6f);
        ImGui::TableSetupColumn("Destino", 0, 2.0f);
        ImGui::TableSetupColumn("Host / Dominio", 0, 2.4f);
        ImGui::TableSetupColumn("Servicio", 0, 0.8f);
    }
    ImGui::TableSetupColumn("Detalle", 0, 1.6f);
    tableHeaders();
    ImGuiListClipper clipper;
    clipper.Begin(int(rows.size()));
    while (clipper.Step()) {
        for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
            const ConnEvent& e = *rows[size_t(i)].e;
            const Conn& c = e.c;
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(fmtClockMs(e.ts).c_str());
            ImGui::TableNextColumn();
            pill(e.open ? "abierta" : "cerrada", e.open ? kGreen : kRed);
            ImGui::TableNextColumn();
            pill(protoName(c.proto), protoColor(c.proto));
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(c.pname.empty() ? "?" : c.pname.c_str());
            if (compact) {
                ImGui::TableNextColumn();
                ImGui::Text("%u %s", unsigned(c.rport), connService(c));
            } else {
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(pidText(c.pid).c_str());
                ImGui::TableNextColumn();
                if (c.hasRemote()) ImGui::TextUnformatted(fmtAddr(c.rstr, c.rport, c.raddr.family == 6).c_str());
                else ImGui::TextColored(kMuted, "local %s", fmtAddr(c.lstr, c.lport, c.laddr.family == 6).c_str());
                ImGui::TableNextColumn();
                ImGui::TextColored(kLink, "%s", rows[size_t(i)].host->c_str());
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(connService(c));
            }
            ImGui::TableNextColumn();
            textMuted(eventDetail(e).c_str());
        }
    }
    ImGui::EndTable();
}

// Franja fija en el borde inferior de la ventana, dibujada directamente (no ocupa layout).
void App::drawStatusBar() {
    ImGuiWindow* win = ImGui::GetCurrentWindow();
    const ImVec2 wp = win->Pos, ws = win->Size;
    const float barH = ImGui::GetTextLineHeight() + 12 * scale;
    const ImVec2 a(wp.x, wp.y + ws.y - barH), b(wp.x + ws.x, wp.y + ws.y);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->PushClipRect(a, b, false);
    dl->AddRectFilled(a, b, ImGui::GetColorU32(ImGuiCol_ChildBg));
    dl->AddLine(a, ImVec2(b.x, a.y), ImGui::GetColorU32(ImGuiCol_Border));

    const float ty = a.y + (barH - ImGui::GetTextLineHeight()) * 0.5f;
    const float gap = 10 * scale;
    float x = a.x + ImGui::GetStyle().WindowPadding.x;
    char buf[256];
    auto text = [&](const ImVec4& col, const char* s) {
        dl->AddText(ImVec2(x, ty), ImGui::GetColorU32(col), s);
        x += ImGui::CalcTextSize(s).x;
    };
    auto sep = [&] {
        x += gap;
        dl->AddLine(ImVec2(x, ty + 3 * scale), ImVec2(x, ty + ImGui::GetTextLineHeight() - 3 * scale),
                    ImGui::GetColorU32(ImGuiCol_Border));
        x += gap + 1;
    };

    // Indicador de captura: en vivo / pausado.
    const bool paused = collector_.paused();
    const float r = 3.5f * scale;
    dl->AddCircleFilled(ImVec2(x + r, ty + ImGui::GetTextLineHeight() * 0.5f + 0.5f), r,
                        ImGui::GetColorU32(paused ? kVtWarn : kGreen));
    x += r * 2 + 7 * scale;
    text(paused ? kVtWarn : kText, paused ? "Pausado" : "En vivo");
    sep();
    std::snprintf(buf, sizeof buf, "NetAnalyzer %s", NETANALYZER_VERSION);
    text(kMuted, buf);
    sep();
    const ImVec2 lic(x, ty);
    const bool overLic = ImGui::IsWindowHovered() &&
                         ImGui::IsMouseHoveringRect(lic, ImVec2(x + ImGui::CalcTextSize("Licencias").x, b.y), false);
    text(overLic ? kText : kMuted, "Licencias");
    if (overLic) {
        ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
        licensesRequested_ |= ImGui::IsMouseClicked(ImGuiMouseButton_Left);
    }
    sep();
    const Updater::Status up = updater_.status();
    if (up.st == Updater::St::Downloading) std::snprintf(buf, sizeof buf, "Descargando %s...", up.release.version.c_str());
    else if (up.st == Updater::St::Ready) std::snprintf(buf, sizeof buf, "Instalar %s", up.release.version.c_str());
    else if (up.st == Updater::St::Available) std::snprintf(buf, sizeof buf, "Versión %s disponible", up.release.version.c_str());
    else std::snprintf(buf, sizeof buf, "Actualizaciones");
    const bool news = up.st >= Updater::St::Available;
    const bool overUp = ImGui::IsWindowHovered() &&
                        ImGui::IsMouseHoveringRect(ImVec2(x, ty), ImVec2(x + ImGui::CalcTextSize(buf).x, b.y), false);
    text(overUp ? kText : news ? kGreen : kMuted, buf);
    if (overUp) {
        ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
        updatesRequested_ |= ImGui::IsMouseClicked(ImGuiMouseButton_Left);
    }
    sep();
    text(kMuted, collector_.sourceName());
    sep();
    std::snprintf(buf, sizeof buf, "%zu sockets  \xC2\xB7  muestreo %.1f ms  \xC2\xB7  %.0f fps", lastSockets_,
                  lastPollMs_, ImGui::GetIO().Framerate);
    text(kMuted, buf);
    if (traffic_.running()) {
        sep();
        std::snprintf(buf, sizeof buf, "\xE2\x86\x93 %s/s   \xE2\x86\x91 %s/s", fmtBytes(tracker_.bytes.rateIn).c_str(),
                      fmtBytes(tracker_.bytes.rateOut).c_str());
        text(kText, buf);
    } else if (settings.traffic && elevated_ && !trafficError_.empty()) {
        sep();
        text(kVtWarn, ("Tráfico: " + trafficError_).c_str());
    }
    if (const char* hint = privilegeHint(); *hint) {
        sep();
        text(kUdp, hint);
    }
    if (!lastError_.empty()) {
        sep();
        text(kRed, lastError_.c_str());
    }
    if (settings.reputation) {
        const Reputation::Status rs = rep_.status();
        sep();
        if (rs.lists == 0)
            std::snprintf(buf, sizeof buf, "Listas negras: %s", rs.downloading ? "descargando..." : "sin descargar");
        else
            std::snprintf(buf, sizeof buf, "Listas negras: %d (%zu entradas, %s)%s", rs.lists, rs.entries,
                          fmtClock(rs.updated).c_str(), rs.downloading ? ", actualizando..." : "");
        text(kMuted, buf);
        if (!rs.error.empty()) {
            sep();
            text(kVtWarn, rs.error.c_str());
        }
    }
    if (vtActive()) {
        const VirusTotal::Status vs = vt_.status();
        sep();
        std::snprintf(buf, sizeof buf, "VirusTotal: %zu en cola, %d/%d hoy", vs.queued, vs.usedToday, vs.perDay);
        text(kMuted, buf);
        if (!vs.error.empty()) {
            sep();
            text(kVtWarn, vs.error.c_str());
        }
    }
    if (!toast_.empty() && nowSeconds() < toastUntil_) {
        const float w = ImGui::CalcTextSize(toast_.c_str()).x;
        x = std::max(x + 2 * gap, b.x - ImGui::GetStyle().WindowPadding.x - w);
        text(toastError_ ? kRed : kGreen, toast_.c_str());
    }
    dl->PopClipRect();
}

void App::drawModals() {
    if (killRequested_) {
        ImGui::OpenPopup("Terminar proceso");
        killRequested_ = false;
    }
    if (ImGui::BeginPopupModal("Terminar proceso", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::Text("¿Terminar %s (PID %d)?", killName_.empty() ? "el proceso" : killName_.c_str(), killPid_);
        textMuted("El programa se cerrará sin guardar nada.");
        ImGui::Spacing();
        ImGui::PushStyleColor(ImGuiCol_Button, withAlpha(kRed, 0.75f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, kRed);
        ImGui::PushStyleColor(ImGuiCol_Border, kRed);
        if (ImGui::Button("Terminar", ImVec2(120 * scale, 0))) {
            std::string err;
            if (killProcess(killPid_, err)) toast("Proceso " + std::to_string(killPid_) + " terminado");
            else toast(err, true);
            ImGui::CloseCurrentPopup();
        }
        ImGui::PopStyleColor(3);
        ImGui::SameLine();
        if (ImGui::Button("Cancelar", ImVec2(120 * scale, 0)) || ImGui::IsKeyPressed(ImGuiKey_Escape))
            ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
    drawLicenses();
    drawUpdates();
    drawVtSettings();
    drawRuleEditor();
    drawActionPrompt();
    drawAdminPrompt();
    drawKeys();
    drawProcCard();
}

void App::applyVtSettings() {
    vt_.configure(settings.vtEnabled && settings.vtKey[0], settings.vtKey, settings.vtPerMinute, settings.vtPerDay);
    intelStale_ = dirty_ = true;
}

// Licencia de NetAnalyzer y avisos de las bibliotecas que lleva dentro.
void App::drawLicenses() {
    if (licensesRequested_) {
        ImGui::OpenPopup("Licencias");
        licensesRequested_ = false;
    }
    if (!ImGui::BeginPopupModal("Licencias", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) return;
    const ImVec2 view = ImGui::GetMainViewport()->WorkSize;
    ImGui::BeginChild("##licenses", ImVec2(std::min(760 * scale, view.x * 0.85f), view.y * 0.65f));
    const char* begin = reinterpret_cast<const char*>(kLicenses);
    ImGui::TextUnformatted(begin, begin + sizeof kLicenses);
    ImGui::EndChild();
    if (ImGui::Button("Cerrar", ImVec2(120 * scale, 0)) || ImGui::IsKeyPressed(ImGuiKey_Escape))
        ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

// ---- actualizaciones
void App::pollUpdates(double now) {
    // En poll() y no al arrancar: así también se busca si el programa lleva días abierto o minimizado.
    if (!firstFrame_ && settings.updateCheck && std::fabs(now - updateAsked_) > 24 * 3600.0) {
        updateAsked_ = now;
        updater_.check();
    }
    const uint64_t gen = updater_.generation();
    if (gen == lastUpdateGen_) return;
    lastUpdateGen_ = gen;
    const Updater::Status s = updater_.status();
    if (s.st == Updater::St::Available && s.release.version != updateSeen_) {
        updateSeen_ = s.release.version;
        toast("Hay una versión nueva: " + s.release.version);
    }
}

void App::drawUpdates() {
    using St = Updater::St;
    if (updatesRequested_) {
        ImGui::OpenPopup("Actualizaciones");
        updatesRequested_ = false;
        const Updater::Status s = updater_.status();
        if (s.st == St::Idle && s.error.empty()) updater_.check();
    }
    ImGui::SetNextWindowSize(ImVec2(620 * scale, 0));
    if (!ImGui::BeginPopupModal("Actualizaciones", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) return;

    const Updater::Status s = updater_.status();
    const Release& r = s.release;
    const bool newer = s.st == St::Available || s.st == St::Downloading || s.st == St::Ready;
    const std::string size = fmtBytes(double(r.size));

    ImGui::Text("Versión instalada: %s", NETANALYZER_VERSION);
    if (s.st == St::Checking) textMuted("Buscando en GitHub...");
    else if (s.st == St::UpToDate) ImGui::TextColored(kGreen, "Tienes la última versión.");
    else if (newer) ImGui::TextColored(kGreen, "Versión nueva: %s", r.version.c_str());
    if (s.checked > 0 && s.st != St::Checking) textMuted(("Última comprobación: " + fmtDateTime(s.checked)).c_str());
    if (!s.error.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Text, kVtWarn);
        ImGui::TextWrapped("No se pudo completar: %s.", s.error.c_str());
        ImGui::PopStyleColor();
    }

    if (newer && !r.notes.empty()) {
        ImGui::Spacing();
        ImGui::TextUnformatted("Novedades");
        ImGui::BeginChild("##notes", ImVec2(0, 220 * scale), ImGuiChildFlags_Border);
        ImGui::PushTextWrapPos(0);
        ImGui::TextUnformatted(r.notes.c_str());
        ImGui::PopTextWrapPos();
        ImGui::EndChild();
    }

    ImGui::Spacing();
    if (s.st == St::Downloading) {
        const float part = r.size ? float(double(s.done) / double(r.size)) : 0.0f;
        ImGui::ProgressBar(part, ImVec2(-130 * scale, 0), (fmtBytes(double(s.done)) + " de " + size).c_str());
        ImGui::SameLine();
        if (ImGui::Button("Cancelar", ImVec2(120 * scale, 0))) updater_.cancel();
    } else if (s.st == St::Ready) {
        ImGui::TextWrapped("Descargada y comprobada. NetAnalyzer se cerrará y se abrirá ya actualizado; los ajustes se "
                           "conservan, pero las estadísticas y el contenido capturado en esta sesión se pierden.");
        if (ImGui::Button("Instalar y reiniciar", ImVec2(200 * scale, 0)) && onInstallUpdate) {
            std::string err;
            onInstallUpdate(err);
        }
    } else if (s.st == St::Available) {
        if (r.asset.empty()) ImGui::TextWrapped("No hay un archivo que instalar en este sistema: descárgala o compílala desde GitHub.");
        else if (ImGui::Button(("Descargar (" + size + ")").c_str(), ImVec2(200 * scale, 0))) updater_.download();
    } else {
        ImGui::BeginDisabled(s.st == St::Checking);
        if (ImGui::Button("Buscar ahora", ImVec2(200 * scale, 0))) updater_.check();
        ImGui::EndDisabled();
    }

    ImGui::Separator();
    if (ImGui::Checkbox("Buscar versiones nuevas al abrir y cada 24 horas", &settings.updateCheck)) {
        updateAsked_ = nowSeconds();  // al activarlo no busca en el acto: para eso está el botón
        ImGui::MarkIniSettingsDirty();
    }
    ImGui::PushTextWrapPos(0);
    textMuted("Solo consulta la página de versiones en GitHub. Nunca descarga ni instala nada sin que lo pidas.");
    ImGui::PopTextWrapPos();
    ImGui::Spacing();
    if (ImGui::Button("Ver en GitHub", ImVec2(150 * scale, 0))) openInBrowser(Updater::releasesUrl());
    ImGui::SameLine(ImGui::GetWindowContentRegionMax().x - 120 * scale);
    if (ImGui::Button("Cerrar", ImVec2(120 * scale, 0)) || ImGui::IsKeyPressed(ImGuiKey_Escape))
        ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

void App::drawVtSettings() {
    if (vtSettingsRequested_) {
        ImGui::OpenPopup("VirusTotal");
        vtSettingsRequested_ = false;
    }
    ImGui::SetNextWindowSize(ImVec2(620 * scale, 0));
    if (!ImGui::BeginPopupModal("VirusTotal", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) return;

    ImGui::TextWrapped("Comprueba las IPs remotas públicas y los ejecutables de los procesos con red contra "
                       "VirusTotal, como hace Process Explorer. Las conexiones y procesos que algún antivirus "
                       "marca como maliciosos se resaltan en rojo, y los sospechosos en naranja.");
    ImGui::Spacing();
    ImGui::TextColored(kVtWarn, "Privacidad:");
    ImGui::SameLine();
    ImGui::TextWrapped("se envían a VirusTotal (Google) las IPs públicas a las que te conectas y el hash SHA-256 de "
                       "cada ejecutable. Nunca se sube ningún archivo. Las IPs privadas y locales no salen de tu equipo.");
    ImGui::Separator();

    bool changed = false;
    bool enabled = settings.vtEnabled;
    if (ImGui::Checkbox("Acepto y quiero activar la comprobación con VirusTotal", &enabled)) {
        settings.vtEnabled = enabled;
        changed = true;
    }

    ImGui::Spacing();
    ImGui::TextUnformatted("API key");
    ImGui::SameLine(140 * scale);
    ImGui::SetNextItemWidth(-90 * scale);
    if (ImGui::InputText("##vtkey", settings.vtKey, sizeof settings.vtKey,
                         vtShowKey_ ? ImGuiInputTextFlags_None : ImGuiInputTextFlags_Password))
        changed = true;
    ImGui::SameLine();
    ImGui::Checkbox("ver", &vtShowKey_);
    ImGui::TextDisabled("Gratis creando una cuenta en virustotal.com (Perfil > API key).");
    ImGui::SameLine();
    if (ImGui::SmallButton("Conseguir una API key")) openInBrowser("https://www.virustotal.com/gui/join-us");

    ImGui::TextUnformatted("Consultas / minuto");
    ImGui::SameLine(140 * scale);
    ImGui::SetNextItemWidth(120 * scale);
    if (ImGui::InputInt("##vtrpm", &settings.vtPerMinute)) {
        settings.vtPerMinute = std::clamp(settings.vtPerMinute, 1, 10000);
        changed = true;
    }
    ImGui::SameLine();
    ImGui::TextUnformatted("Consultas / día");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(120 * scale);
    if (ImGui::InputInt("##vtday", &settings.vtPerDay, 50, 500)) {
        settings.vtPerDay = std::clamp(settings.vtPerDay, 1, 10000000);
        changed = true;
    }
    ImGui::TextDisabled("Plan gratuito: 4 por minuto y 500 al día. Los resultados se guardan en caché "
                        "(IPs 24 h, ejecutables 7 días).");

    if (settings.vtEnabled && !settings.vtKey[0]) ImGui::TextColored(kVtWarn, "Falta la API key.");
    const VirusTotal::Status st = vt_.status();
    if (settings.vtEnabled && settings.vtKey[0]) {
        ImGui::Text("En cola: %zu   Consultas hoy: %d/%d", st.queued, st.usedToday, st.perDay);
        if (!st.error.empty()) ImGui::TextColored(kVtWarn, "%s", st.error.c_str());
    }
    if (changed) {
        applyVtSettings();
        ImGui::MarkIniSettingsDirty();
    }

    ImGui::Separator();
    if (ImGui::Button("Vaciar caché", ImVec2(130 * scale, 0))) {
        vt_.clearCache();
        toast("Caché de VirusTotal vaciada");
    }
    ImGui::SameLine(ImGui::GetWindowContentRegionMax().x - 120 * scale);
    if (ImGui::Button("Cerrar", ImVec2(120 * scale, 0)) || ImGui::IsKeyPressed(ImGuiKey_Escape))
        ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

void App::requestKill(int pid, const std::string& name) {
    killPid_ = pid;
    killName_ = name;
    killRequested_ = true;
}

void App::toast(const std::string& msg, bool error) {
    toast_ = msg;
    toastError_ = error;
    toastUntil_ = nowSeconds() + 6;
}

void App::exportCsv() {
    static const char* tabNames[] = {"conexiones", "hosts", "procesos", "eventos", "alertas", "historial", "bloqueos", "contenido"};
    const std::time_t t = std::time(nullptr);
    std::tm tm{};
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    char stamp[32];
    std::strftime(stamp, sizeof stamp, "%Y%m%d_%H%M%S", &tm);
    const std::string file = std::string("netanalyzer_") + tabNames[currentTab_] + "_" + stamp + ".csv";
    std::ofstream out(file, std::ios::binary);
    if (!out) {
        toast("No se pudo crear " + file, true);
        return;
    }
    out << "\xEF\xBB\xBF";  // BOM para que Excel lo abra como UTF-8
    auto row = [&out](std::initializer_list<std::string> fields) {
        bool first = true;
        for (const auto& f : fields) {
            if (!first) out << ',';
            out << csvField(f);
            first = false;
        }
        out << "\r\n";
    };
    const double now = viewNow();
    switch (currentTab_) {
        case 0:
            row({"Proto", "Proceso", "PID", "Local", "IP remota", "Puerto", "Servicio", "Host", "Estado", "Ambito",
                 "Reputacion", "Listas", "Organizacion", "VT_IP", "VT_IP_veredicto", "VT_proceso",
                 "VT_proceso_veredicto", "Duracion_s", "Desde", "Servicios", "Editor", "Proceso_padre", "Ruta", "Recibido_B", "Enviado_B"});
            for (const auto& r : connRows_) {
                const Conn& c = r.lc->c;
                row({protoName(c.proto), c.pname, pidText(c.pid), fmtAddr(c.lstr, c.lport, c.laddr.family == 6),
                     c.rstr, c.rport ? std::to_string(c.rport) : "", connService(c), r.host->name, c.status,
                     scopeName(ipScope(c.raddr)), r.host->rep.label(), r.host->rep.lists, orgOf(r.host->rep, r.host->vt),
                     r.host->vt.label(), r.host->vt.verdict(), r.proc->vt.label(),
                     r.proc->vt.verdict(), std::to_string(r.lc->age(now)), fmtClock(r.lc->firstSeen), joinServices(r.proc->d),
                     r.proc->d.sign.label(), r.proc->d.parentLabel(), r.proc->path,
                     std::to_string(r.lc->bytes.in), std::to_string(r.lc->bytes.out)});
            }
            break;
        case 1:
            row({"IP", "Host", "Ambito", "Reputacion", "Listas", "AS", "VirusTotal", "VT_veredicto", "Organizacion",
                 "Pais", "Conexiones", "Activas", "Conex_min", "Intervalo_medio_s", "Ultimo_intervalo_s",
                 "Intervalo_min_s", "Intervalo_max_s", "Procesos", "Puertos", "Primera_vez", "Ultima_vez",
                 "Periodo_s", "Regularidad", "Recibido_B", "Enviado_B"});
            for (const auto& r : hostRows_) {
                const HostStats& h = *r.h;
                row({h.ipStr, r.info->name, scopeName(h.scope), r.info->rep.label(), r.info->rep.lists, r.info->rep.asn, r.info->vt.label(),
                     r.info->vt.verdict(), orgOf(r.info->rep, r.info->vt), countryOf(r.info->rep, r.info->vt),
                     std::to_string(h.total), std::to_string(h.active),
                     std::to_string(h.ratePerMin(now)), std::to_string(h.avgInterval()),
                     std::to_string(h.lastInterval()), std::to_string(h.minInterval), std::to_string(h.maxInterval),
                     h.procsStr, h.portsStr, fmtClock(h.firstSeen), fmtClock(h.lastSeen),
                     h.beacon.score < 0 ? "" : std::to_string(h.beacon.period),
                     h.beacon.score < 0 ? "" : std::to_string(h.beacon.score),
                     std::to_string(h.bytes.in), std::to_string(h.bytes.out)});
            }
            break;
        case 2:
            row({"Proceso", "PID", "VirusTotal", "VT_veredicto", "SHA256", "Ruta", "TCP_activas", "UDP_activos",
                 "En_escucha", "Conexiones_abiertas", "Hosts_unicos", "Servicios", "Editor", "Proceso_padre",
                 "Recibido_B", "Enviado_B"});
            for (const auto& r : procRows_) {
                const ProcStats& p = *r.p;
                row({p.name, pidText(p.pid), r.info->vt.label(), r.info->vt.verdict(), r.info->vt.sha256, r.info->path,
                     std::to_string(p.activeTcp), std::to_string(p.activeUdp), std::to_string(p.listening),
                     std::to_string(p.total), std::to_string(p.hosts.size()), joinServices(r.info->d),
                     r.info->d.sign.label(), r.info->d.parentLabel(), std::to_string(p.bytes.in),
                     std::to_string(p.bytes.out)});
            }
            break;
        case 4:
            row({"Hora", "Motivo", "Detalle"});
            for (const AlertEntry& e : alertLog_) row({fmtClock(e.ts), e.source, e.text});
            break;
        case 6:
            row({"Tipo", "Bloqueado", "Activo"});
            for (const Block& b : blocker_.state().blocks) row({b.program ? "programa" : "ip", b.target, b.enabled ? "1" : "0"});
            break;
        case 7:
            row({"Hora", "Proceso", "PID", "Protocolo", "Cliente", "Servidor", "Contenido", "Enviado_B", "Recibido_B"});
            for (const FlowInfo& f : flowList_)
                row({fmtClockMs(f.first), f.pname, pidText(f.pid), f.kind, fmtAddr(f.addr[0].str(), f.port[0], f.addr[0].family == 6),
                     fmtAddr(f.addr[1].str(), f.port[1], f.addr[1].family == 6), f.title, std::to_string(f.bytes[0]), std::to_string(f.bytes[1])});
            break;
        case 5:
            row({"Ultima_vez", "Primera_vez", "Proceso", "Proto", "IP remota", "Puerto", "Host", "Organizacion", "Pais",
                 "Conexiones", "Recibido_B", "Enviado_B", "Ruta"});
            if (histStale_) rebuildHistory();
            for (const HistoryRow* h : histRows_)
                row({fmtDateTime(h->last), fmtDateTime(h->first), h->proc, protoName(h->proto), h->ip,
                     std::to_string(h->port), h->host, h->org, h->country, std::to_string(h->count),
                     std::to_string(h->in), std::to_string(h->out), h->path});
            break;
        default:
            row({"Hora", "Evento", "Proto", "Proceso", "PID", "Destino", "Host", "Servicio", "Detalle"});
            ensureEventRows();
            for (const auto& r : eventRows_) {
                const ConnEvent& e = *r.e;
                const Conn& c = e.c;
                row({fmtClockMs(e.ts), e.open ? "abierta" : "cerrada", protoName(c.proto), c.pname, pidText(c.pid),
                     c.hasRemote() ? fmtAddr(c.rstr, c.rport, c.raddr.family == 6) : "", *r.host, connService(c),
                     eventDetail(e)});
            }
            break;
    }
    std::error_code ec;
    toast("Exportado: " + std::filesystem::absolute(file, ec).string());
}

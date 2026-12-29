// Pestaña "Contenido" (paquetes capturados, TLS descifrado y HTTP), claves TLS y ficha de proceso.
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <thread>
#include <unordered_set>

#include "app/app.h"
#include "app/ui.h"
#include "core/crypto.h"
#include "imgui.h"
#include "imgui_internal.h"

struct App::CardJob {
    std::mutex mutex;
    bool done = false;
    ProcExtra extra;
};

namespace {

enum LineColor { LC_Text, LC_Client, LC_Server, LC_Name, LC_Muted, LC_Warn };
const ImVec4 kLineColors[] = {kText, kUdp, kTcp, kLink, kMuted, kVtWarn};
constexpr size_t kMaxShown = 1 << 20;  // lo que se dibuja; con "Guardar" sale entero
constexpr size_t kWrap = 200;          // las líneas más largas se parten

enum FlowCol { FC_Time, FC_Proc, FC_Kind, FC_Dest, FC_Title, FC_Sent, FC_Recv, FC_Count };

std::string addrText(const IpAddr& ip, uint16_t port) { return fmtAddr(ip.str(), port, ip.family == 6); }

std::string configDir() {
    const std::string ini = configFilePath();
    const size_t slash = ini.find_last_of("/\\");
    return slash == std::string::npos ? std::string() : ini.substr(0, slash + 1);
}
std::string ownKeyPath() { return configDir() + "netanalyzer_claves.log"; }

// Bytes del carácter UTF-8 válido que empieza en `i`, o 0.
size_t utf8Len(const std::string& s, size_t i) {
    const uint8_t c = uint8_t(s[i]);
    const size_t n = c >= 0xc2 && c < 0xe0 ? 2 : (c & 0xf0) == 0xe0 ? 3 : c >= 0xf0 && c < 0xf5 ? 4 : 0;
    if (!n || i + n > s.size()) return 0;
    for (size_t k = 1; k < n; ++k)
        if ((uint8_t(s[i + k]) & 0xc0) != 0x80) return 0;
    return n;
}

template <typename Lines>
void addText(Lines& out, const std::string& s, size_t from, size_t len, int color) {
    std::string line;
    size_t width = 0;
    auto flush = [&] {
        out.push_back({std::move(line), color});
        line.clear();
        width = 0;
    };
    const size_t end = std::min(s.size(), from + len);
    for (size_t i = from; i < end;) {
        const char c = s[i];
        if (c == '\n') {
            flush();
            ++i;
            continue;
        }
        if (width >= kWrap) flush();
        if (c == '\t') line += "    ";
        else if (c == '\r') {}
        else if (c >= 32 && c != 127) line += c;
        else if (const size_t n = uint8_t(c) >= 0x80 ? utf8Len(s, i) : 0) {
            line.append(s, i, n);
            i += n - 1;
        } else {
            line += '.';  // no imprimible
        }
        ++i;
        ++width;
    }
    if (!line.empty()) flush();
}

template <typename Lines>
void addHex(Lines& out, const std::string& s, size_t from, size_t len, int color) {
    const size_t end = std::min(s.size(), from + len);
    for (size_t row = from; row < end; row += 16) {
        char buf[96];
        int n = std::snprintf(buf, sizeof buf, "%08zx  ", row);
        for (size_t i = 0; i < 16; ++i)
            n += row + i < end ? std::snprintf(buf + n, sizeof buf - size_t(n), "%02x %s", unsigned(uint8_t(s[row + i])), i == 7 ? " " : "")
                               : std::snprintf(buf + n, sizeof buf - size_t(n), "   %s", i == 7 ? " " : "");
        std::string line(buf, size_t(n));
        line += ' ';
        for (size_t i = row; i < std::min(end, row + 16); ++i) line += s[i] >= 32 && s[i] != 127 ? s[i] : '.';
        out.push_back({std::move(line), color});
    }
}

template <typename Lines>
std::string joined(const Lines& lines) {
    std::string out;
    for (const auto& l : lines) out += l.text + "\n";
    return out;
}

// Fila "nombre: valor" de una ficha de dos columnas. Clic derecho en el valor: copiar.
void field(const char* name, const std::string& value, const ImVec4& col = kText) {
    if (value.empty()) return;
    ImGui::TableNextRow();
    ImGui::TableNextColumn();
    textMuted(name);
    ImGui::TableNextColumn();
    ImGui::PushStyleColor(ImGuiCol_Text, col);
    ImGui::PushTextWrapPos(0);
    ImGui::TextUnformatted(value.c_str());
    ImGui::PopTextWrapPos();
    ImGui::PopStyleColor();
    ImGui::PushID(name);
    if (ImGui::BeginPopupContextItem("##copy", ImGuiPopupFlags_MouseButtonRight)) {
        if (ImGui::MenuItem("Copiar")) ImGui::SetClipboardText(value.c_str());
        ImGui::EndPopup();
    }
    ImGui::PopID();
}

bool beginFields(const char* id) {
    if (!ImGui::BeginTable(id, 2, ImGuiTableFlags_SizingFixedFit)) return false;
    ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 170 * gScale);
    ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthStretch);
    return true;
}

bool isBrowser(const std::string& path) {  // los basados en Chromium
    const std::string p = toLower(path);
    for (const char* n : {"chrome", "chromium", "msedge", "brave", "vivaldi", "opera"})
        if (p.find(n, p.find_last_of("/\\") + 1) != std::string::npos) return true;
    return false;
}

}  // namespace

bool App::canLogKeys(const std::string& path) {
    const std::string p = toLower(path);
    return !path.empty() && p.find("\\windows\\") == std::string::npos && p.find("/usr/sbin/") != 0;
}

void App::initContent() {
    flowSort_ = {FC_Time, false};
    std::error_code ec;
    if (settings.keyFile.empty()) {
        // Restos de una sesión que no se cerró bien; si otro programa aún lo usa, no se deja borrar.
        std::filesystem::remove(std::filesystem::u8path(ownKeyPath()), ec);
        if (const char* env = std::getenv("SSLKEYLOGFILE")) settings.keyFile = env;
    }
    std::snprintf(keyPath_, sizeof keyPath_, "%s", settings.keyFile.c_str());
    inspector_.keys.setFile(settings.keyFile);
}

bool App::contentChanged() const {
    return currentTab_ == 7 && (inspector_.generation() != lastAnalysisGen_ ||
                                (inspector_.flows.generation() != lastFlowGen_ && nowSeconds() - flowsRead_ > 0.5));
}

void App::toggleCapture() {
    if (capture_.running()) {
        capture_.stop();
        return;
    }
    std::string err;
    if (capture_.start(err)) toast("Capturando el contenido en " + std::to_string(capture_.devices()) + " interfaces");
    else toast("No se pudo capturar: " + err, true);
}

// Busca de qué programa es cada conversación entre las conexiones que ve el sistema.
void App::matchOwners() {
    std::unordered_map<ConnKey, const LiveConn*, ConnKeyHash> tcp;
    std::map<std::pair<IpAddr, uint16_t>, const LiveConn*> udp;
    std::unordered_set<IpAddr, IpAddrHash> local;
    std::unordered_set<uint16_t> listening;
    auto plain = [](const IpAddr& a) { return a.isV4Mapped() ? IpAddr::fromV4(a.b.data() + 12) : a; };
    for (const auto& [k, lc] : tracker_.live) {
        const Conn& c = lc.c;
        if (c.pid <= 0) continue;
        const IpAddr l = plain(c.laddr);
        if (!l.isUnspecified()) local.insert(l);
        if (c.proto == Proto::TCP && !c.hasRemote()) listening.insert(c.lport);
        if (c.proto == Proto::TCP) tcp[{Proto::TCP, l, plain(c.raddr), c.lport, c.rport, 0}] = &lc;
        else udp[{l.isUnspecified() ? IpAddr() : l, c.lport}] = &lc;
    }
    for (const FlowInfo& f : inspector_.flows.list()) {
        if (f.pid > 0) continue;
        const LiveConn* owner = nullptr;
        if (f.midstream && local.count(f.addr[1]) && !local.count(f.addr[0]) && !listening.count(f.port[1])) {
            inspector_.flows.flip(f.id);  // en la siguiente vuelta ya se verá del derecho
            continue;
        }
        for (int d = 0; d < 2 && !owner; ++d) {
            if (f.proto == Proto::TCP) {
                const auto it = tcp.find({Proto::TCP, f.addr[d], f.addr[1 - d], f.port[d], f.port[1 - d], 0});
                if (it != tcp.end()) owner = it->second;
            } else if (local.count(f.addr[d])) {
                auto it = udp.find({f.addr[d], f.port[d]});
                if (it == udp.end()) it = udp.find({IpAddr(), f.port[d]});
                if (it != udp.end()) owner = it->second;
            }
        }
        // Un puerto reutilizado puede coincidir con una conexión que ya se había cerrado.
        if (owner && !(owner->st == LiveConn::St::Closed && owner->closedAt < f.first))
            inspector_.flows.setOwner(f.id, owner->c.pid, owner->c.pname);
    }
}

void App::refreshFlows() {
    const double now = nowSeconds();
    const uint64_t gen = inspector_.flows.generation();
    const bool stale = gen != lastFlowGen_ && std::fabs(now - flowsRead_) > 0.5;
    if (stale || flowFilter_ != filter_ || std::fabs(now - flowsRead_) > 3) {
        lastFlowGen_ = gen;
        flowsRead_ = now;
        flowFilter_ = filter_;
        matchOwners();
        flowList_ = inspector_.flows.list(&inspector_.keys);
        auto skip = [this](const FlowInfo& f) {
            if ((f.proto == Proto::TCP && !settings.tcp) || (f.proto == Proto::UDP && !settings.udp)) return true;
            if (!settings.localhost && ipScope(f.addr[1]) == Scope::Loopback) return true;
            if (query_.empty()) return false;
            hay_.clear();
            hay_.add(Field::Proto, protoName(f.proto));
            hay_.add(Field::Proc, f.pname);
            hay_.add(Field::Pid, f.pid > 0 ? std::to_string(f.pid) : "");
            if (f.pid > 0) addTree(f.pid, procIntel(f.pid, f.pname).d);
            for (int d = 0; d < 2; ++d) {
                hay_.add(Field::Ip, f.addr[d].str());
                hay_.add(Field::Port, std::to_string(f.port[d]));
            }
            hay_.add(Field::Service, f.kind);
            hay_.add(Field::Host, resolver_.name(f.addr[1]));
            hay_.add(Field::Any, f.title);
            return !query_.match(hay_);
        };
        flowList_.erase(std::remove_if(flowList_.begin(), flowList_.end(), skip), flowList_.end());
        flowSort_.dirty = true;
    }
    if (const uint64_t g = inspector_.generation(); g != lastAnalysisGen_) {
        lastAnalysisGen_ = g;
        const auto a = inspector_.result();
        analysis_ = a && a->flow->id == selFlow_ ? a : nullptr;
        textReady_ = hexReady_ = false;
        httpReady_ = size_t(-1);
    }
}

void App::selectFlow(uint64_t id) {
    if (id == selFlow_) return;
    selFlow_ = id;
    hasContentConn_ = false;
    analysis_.reset();
    selHttp_ = 0;
    pickHttp_ = true;
    inspector_.select(id);
}

void App::showContent(const Conn& c) {
    selectFlow(inspector_.flows.find(c));
    contentConn_ = c;
    hasContentConn_ = true;
    pendingTab_ = 7;
}

void App::saveBytes(const char* what, const char* ext, const std::string& data) {
    char stamp[32];
    const std::time_t t = std::time(nullptr);
    std::strftime(stamp, sizeof stamp, "%Y%m%d_%H%M%S", std::localtime(&t));
    const std::string file = std::string("netanalyzer_") + what + "_" + stamp + ext;
    std::ofstream out(file, std::ios::binary);
    out.write(data.data(), std::streamsize(data.size()));
    out.close();
    std::error_code ec;
    if (out) toast("Guardado: " + std::filesystem::absolute(file, ec).u8string());
    else toast("No se pudo guardar " + file, true);
}

// ------------------------------------------------------------------ pestaña

void App::drawContent() {
    refreshFlows();
    if (!Capture::installed()) {
        ImGui::Dummy(ImVec2(0, 6 * scale));
        ImGui::TextWrapped("%s", Capture::installHint());
#ifdef _WIN32
        if (ImGui::Button("Descargar Npcap")) openInBrowser("https://npcap.com/#download");
        ImGui::SameLine();
        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("Después de instalarlo, cierra y vuelve a abrir NetAnalyzer.");
#endif
        if (hasContentConn_) drawFlowDetail();
        return;
    }
    const bool on = capture_.running();
    if (on) ImGui::PushStyleColor(ImGuiCol_Button, withAlpha(kRed, 0.55f));
    else ImGui::PushStyleColor(ImGuiCol_Button, withAlpha(kAccent, 0.75f));
    if (ImGui::Button(on ? "Detener captura###cap" : "Capturar contenido###cap", ImVec2(170 * scale, 0))) toggleCapture();
    ImGui::PopStyleColor();
    ImGui::SetItemTooltip("Lee lo que envían y reciben los programas de este equipo.\n"
                          "Se guarda solo en memoria y se pierde al cerrar NetAnalyzer.");
    ImGui::SameLine();
    if (ImGui::Button("Claves TLS...")) keysRequested_ = true;
    ImGui::SetItemTooltip("Para ver en claro el contenido cifrado (HTTPS)");
    ImGui::SameLine();
    ImGui::BeginDisabled(flowList_.empty() && inspector_.flows.totalBytes() == 0);
    if (ImGui::Button("Vaciar")) {
        inspector_.flows.clear();
        flowList_.clear();
        selectFlow(0);
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::AlignTextToFramePadding();
    if (on || inspector_.flows.totalBytes()) {
        std::string s = fmtBytes(double(inspector_.flows.totalBytes())) + " en memoria  \xC2\xB7  claves de " +
                        std::to_string(inspector_.keys.sessions()) + " sesiones TLS";
        ImGui::TextDisabled("%s", s.c_str());
        if (const uint64_t lost = capture_.dropped()) {
            ImGui::SameLine();
            ImGui::TextColored(kVtWarn, "%llu paquetes perdidos", static_cast<unsigned long long>(lost));
        }
    } else {
        ImGui::TextDisabled("Solo se ven las conexiones que se abran con la captura en marcha.");
    }
    if (flowList_.empty() && !hasContentConn_) {
        ImGui::Dummy(ImVec2(0, 8 * scale));
        if (on) ImGui::TextUnformatted(query_.empty() ? "Esperando tráfico..." : "Nada de lo capturado cumple el filtro.");
        else ImGui::TextUnformatted("Pulsa \"Capturar contenido\" para ver qué envía y recibe cada programa.");
        ImGui::TextDisabled("El HTTP y los demás protocolos sin cifrar se ven directamente, como en Wireshark.");
        ImGui::TextDisabled("Para el HTTPS hacen falta las claves del programa: \"Claves TLS...\" explica cómo obtenerlas.");
        return;
    }
    const float h = ImGui::GetContentRegionAvail().y;
    ImGui::BeginChild("##flows", ImVec2(0, h * 0.42f), ImGuiChildFlags_ResizeY);
    drawFlowTable();
    ImGui::EndChild();
    drawFlowDetail();
}

void App::drawFlowTable() {
    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable | ImGuiTableFlags_Hideable | ImGuiTableFlags_Sortable |
                                  ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersOuter | ImGuiTableFlags_BordersV |
                                  ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
    if (!ImGui::BeginTable("flows", FC_Count, flags)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Hora", ImGuiTableColumnFlags_DefaultSort | ImGuiTableColumnFlags_PreferSortDescending, 1.1f, FC_Time);
    ImGui::TableSetupColumn("Proceso", 0, 1.8f, FC_Proc);
    ImGui::TableSetupColumn("Protocolo", 0, 1.9f, FC_Kind);
    ImGui::TableSetupColumn("Destino", 0, 2.6f, FC_Dest);
    ImGui::TableSetupColumn("Contenido", 0, 6.0f, FC_Title);
    ImGui::TableSetupColumn("Enviado", ImGuiTableColumnFlags_PreferSortDescending, 0.9f, FC_Sent);
    ImGui::TableSetupColumn("Recibido", ImGuiTableColumnFlags_PreferSortDescending, 0.9f, FC_Recv);
    tableHeaders();
    if (takeSort(flowSort_.col, flowSort_.asc, flowSort_.dirty)) {
        std::stable_sort(flowList_.begin(), flowList_.end(), [this](const FlowInfo& a, const FlowInfo& b) {
            int r = 0;
            switch (flowSort_.col) {
                case FC_Proc: r = cmpStrI(a.pname, b.pname); break;
                case FC_Kind: r = cmpStrI(a.kind, b.kind); break;
                case FC_Dest: r = a.addr[1] == b.addr[1] ? cmp3(a.port[1], b.port[1]) : cmp3(a.addr[1], b.addr[1]); break;
                case FC_Title: r = cmpStrI(a.title, b.title); break;
                case FC_Sent: r = cmp3(a.bytes[0], b.bytes[0]); break;
                case FC_Recv: r = cmp3(a.bytes[1], b.bytes[1]); break;
            }
            if (r == 0) r = cmp3(a.id, b.id);
            return flowSort_.asc ? r < 0 : r > 0;
        });
    }
    ImGuiListClipper clipper;
    clipper.Begin(int(flowList_.size()));
    uint64_t clicked = 0;
    while (clipper.Step()) {
        for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
            const FlowInfo& f = flowList_[size_t(i)];
            ImGui::TableNextRow();
            ImGui::PushID(int(f.id));
            ImGui::TableSetColumnIndex(FC_Time);
            if (ImGui::Selectable("##row", f.id == selFlow_, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap)) clicked = f.id;
            if (ImGui::BeginPopupContextItem("##ctx")) {
                if (ImGui::MenuItem("Ver contenido")) clicked = f.id;
                if (!f.title.empty() && ImGui::MenuItem("Copiar contenido de la fila")) ImGui::SetClipboardText(f.title.c_str());
                if (ImGui::MenuItem("Copiar destino")) ImGui::SetClipboardText(addrText(f.addr[1], f.port[1]).c_str());
                if (f.pid > 0) {
                    ImGui::Separator();
                    if (ImGui::MenuItem("Ficha del proceso...")) openProcCard(f.pid, f.pname);
                    if (!f.pname.empty() && ImGui::MenuItem("Filtrar por este proceso")) setFilter("proc:=" + quoteTerm(f.pname));
                }
                ImGui::EndPopup();
            }
            ImGui::SameLine(0, 0);
            ImGui::TextUnformatted(fmtClock(f.first).c_str());
            if (ImGui::TableSetColumnIndex(FC_Proc)) {
                if (f.pid > 0) ImGui::TextUnformatted(f.pname.empty() ? std::to_string(f.pid).c_str() : f.pname.c_str());
                else {
                    textMuted("?");
                    ImGui::SetItemTooltip("La conexión duró menos que el muestreo y no se pudo ver de quién era");
                }
            }
            if (ImGui::TableSetColumnIndex(FC_Kind)) {
                const bool secret = f.kind == "TLS" || f.kind == "QUIC" || f.kind == "SSH";
                const bool opened = f.kind.find("sobre TLS") != std::string::npos;
                const std::string label = f.kind.empty() ? protoName(f.proto) : f.kind;
                pill(label.c_str(), secret ? f.hasKey ? kGreen : kMuted : opened ? kGreen : protoColor(f.proto));
                if (secret) ImGui::SetItemTooltip("%s", f.hasKey ? "Cifrado, pero hay clave para verlo" : "Cifrado: no hay clave");
                else if (opened) ImGui::SetItemTooltip("Descifrado con las claves del programa");
            }
            if (ImGui::TableSetColumnIndex(FC_Dest)) ImGui::TextUnformatted(addrText(f.addr[1], f.port[1]).c_str());
            if (ImGui::TableSetColumnIndex(FC_Title)) {
                if (!f.title.empty()) ImGui::TextColored(kLink, "%s", f.title.c_str());
                else if (const std::string name = resolver_.name(f.addr[1]); !name.empty()) textMuted(name.c_str());
            }
            if (ImGui::TableSetColumnIndex(FC_Sent)) textRight(fmtBytes(double(f.bytes[0])));
            if (ImGui::TableSetColumnIndex(FC_Recv)) textRight(fmtBytes(double(f.bytes[1])));
            ImGui::PopID();
        }
    }
    ImGui::EndTable();
    if (clicked) selectFlow(clicked);
}

void App::drawFlowDetail() {
    if (!selFlow_ && !hasContentConn_) {
        ImGui::TextDisabled("Elige una conversación para ver su contenido.");
        return;
    }
    // Se pidió antes de que hubiera nada capturado: puede haber aparecido después.
    if (!selFlow_ && hasContentConn_ && capture_.running()) {
        if (const uint64_t id = inspector_.flows.find(contentConn_)) {
            const Conn c = contentConn_;
            selectFlow(id);
            contentConn_ = c;
            hasContentConn_ = true;
        }
    }
    const Analysis* a = analysis_.get();
    ImGui::BeginChild("##detail", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_NoScrollbar);
    ImGui::PushStyleColor(ImGuiCol_TabSelected, withAlpha(kAccent, 0.22f));
    const bool tabs = ImGui::BeginTabBar("##detailtabs");
    if (tabs) {
        if (ImGui::BeginTabItem("Resumen")) {
            ImGui::BeginChild("##sum");
            drawFlowSummary(a);
            ImGui::EndChild();
            ImGui::EndTabItem();
        }
        if (a && !a->http.empty()) {
            char label[48];
            std::snprintf(label, sizeof label, "HTTP  \xC2\xB7  %zu###http", a->http.size());
            const bool open = ImGui::BeginTabItem(label, nullptr, pickHttp_ ? ImGuiTabItemFlags_SetSelected : 0);
            pickHttp_ = false;
            if (open) {
                drawHttp(*a);
                ImGui::EndTabItem();
            }
        }
        for (const bool hex : {false, true}) {
            if (!a || a->chunks().empty()) break;
            if (!ImGui::BeginTabItem(hex ? "Hexadecimal" : "Texto")) continue;
            TextView& v = hex ? hexView_ : textView_;
            bool& ready = hex ? hexReady_ : textReady_;
            if (!ready) {
                ready = true;
                v = {};
                size_t shown = 0;
                const size_t limit = hex ? kMaxShown / 4 : kMaxShown;
                for (const Chunk& c : a->chunks()) {
                    if (shown >= limit) {
                        v.cut = true;
                        break;
                    }
                    const size_t len = std::min(c.len, limit - shown);
                    v.cut |= len < c.len;
                    shown += len;
                    v.lines.push_back({std::string(c.dir ? "<<< servidor  " : ">>> cliente  ") + fmtClockMs(c.ts) + "  " + fmtBytes(double(c.len)), LC_Muted});
                    const int color = c.dir ? LC_Server : LC_Client;
                    if (hex) addHex(v.lines, a->data(c.dir), c.off, len, color);
                    else addText(v.lines, a->data(c.dir), c.off, len, color);
                }
            }
            if (a->tls.present && !a->tls.decrypted) ImGui::TextColored(kVtWarn, "Cifrado: esto es lo que viaja por la red. %s", a->tls.problem.c_str());
            else if (a->tls.decrypted) ImGui::TextColored(kGreen, "Descifrado con las claves del programa.");
            else ImGui::TextDisabled("Sin cifrar.");
            ImGui::SameLine();
            if (ImGui::SmallButton("Copiar")) ImGui::SetClipboardText(joined(v.lines).c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton("Guardar")) {
                std::string all;
                for (const Chunk& c : a->chunks()) all.append(a->data(c.dir), c.off, c.len);
                saveBytes("contenido", ".bin", all);
            }
            ImGui::SetItemTooltip("Guarda los bytes de los dos sentidos, en el orden en que viajaron");
            drawTextView(hex ? "##hex" : "##text", v);
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    ImGui::PopStyleColor();
    ImGui::EndChild();
}

void App::drawTextView(const char* id, const TextView& v) {
    ImGui::BeginChild(id, ImVec2(0, 0), ImGuiChildFlags_Border, ImGuiWindowFlags_HorizontalScrollbar);
    if (gMono) ImGui::PushFont(gMono);
    ImGuiListClipper clipper;
    clipper.Begin(int(v.lines.size()), ImGui::GetTextLineHeightWithSpacing());
    while (clipper.Step())
        for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
            const TextLine& l = v.lines[size_t(i)];
            ImGui::PushStyleColor(ImGuiCol_Text, kLineColors[l.color]);
            ImGui::TextUnformatted(l.text.c_str());
            ImGui::PopStyleColor();
        }
    if (gMono) ImGui::PopFont();
    if (v.cut) ImGui::TextColored(kVtWarn, "Hay más contenido: usa \"Guardar\" para verlo entero.");
    ImGui::EndChild();
}

void App::drawHttp(const Analysis& a) {
    selHttp_ = std::min(selHttp_, a.http.size() - 1);
    const float w = ImGui::GetContentRegionAvail().x;
    if (ImGui::BeginChild("##httplist", ImVec2(w * 0.38f, 0), ImGuiChildFlags_ResizeX)) {
        if (ImGui::BeginTable("http", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Método", 0, 0.9f);
            ImGui::TableSetupColumn("URL", 0, 5.0f);
            ImGui::TableSetupColumn("Estado", 0, 0.8f);
            ImGui::TableSetupColumn("Tamaño", 0, 1.0f);
            ImGui::TableSetupColumn("Tiempo", 0, 1.0f);
            tableHeaders();
            ImGuiListClipper clipper;
            clipper.Begin(int(a.http.size()));
            while (clipper.Step())
                for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                    const HttpExchange& x = a.http[size_t(i)];
                    ImGui::TableNextRow();
                    ImGui::PushID(i);
                    ImGui::TableNextColumn();
                    if (ImGui::Selectable("##row", selHttp_ == size_t(i), ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap)) selHttp_ = size_t(i);
                    if (ImGui::BeginPopupContextItem("##ctx")) {
                        if (ImGui::MenuItem("Copiar URL")) ImGui::SetClipboardText(x.url.c_str());
                        ImGui::EndPopup();
                    }
                    ImGui::SameLine(0, 0);
                    ImGui::TextUnformatted(x.method.empty() ? "?" : x.method.c_str());
                    ImGui::TableNextColumn();
                    ImGui::TextColored(kLink, "%s", x.url.c_str());
                    ImGui::TableNextColumn();
                    if (x.status) ImGui::TextColored(x.status >= 500 ? kRed : x.status >= 400 ? kVtWarn : x.status >= 300 ? kMuted : kGreen, "%d", x.status);
                    else textMuted("...");
                    ImGui::TableNextColumn();
                    textRight(fmtBytes(double(x.resp.wireBody)));
                    ImGui::TableNextColumn();
                    if (x.tsEnd > 0 && x.ts > 0) textRight(fmtDuration(std::max(0.0, x.tsEnd - x.ts)));
                    ImGui::PopID();
                }
            ImGui::EndTable();
        }
    }
    ImGui::EndChild();
    ImGui::SameLine();
    ImGui::BeginChild("##httpmsg");
    const HttpExchange& x = a.http[selHttp_];
    if (httpReady_ != selHttp_) {
        httpReady_ = selHttp_;
        httpView_ = {};
        auto add = [this](const HttpMessage& m, const char* title, int color) {
            httpView_.lines.push_back({title, LC_Muted});
            if (!m.present) {
                httpView_.lines.push_back({"(no se ha visto)", LC_Muted});
                return;
            }
            addText(httpView_.lines, m.line, 0, m.line.size(), color);
            for (const auto& [name, value] : m.headers)
                if (name[0] != ':') addText(httpView_.lines, name + ": " + value, 0, std::string::npos / 2, LC_Name);
            httpView_.lines.push_back({"", LC_Text});
            if (!m.note.empty()) httpView_.lines.push_back({"[" + m.note + "]", LC_Warn});
            if (!m.complete) httpView_.lines.push_back({"[incompleto: aún no ha llegado todo o la captura se detuvo]", LC_Warn});
            if (m.body.empty()) return;
            const size_t sample = std::min<size_t>(m.body.size(), 512);
            size_t odd = 0;
            for (size_t i = 0; i < sample; ++i) odd += uint8_t(m.body[i]) < 32 && !std::strchr("\r\n\t", m.body[i]);
            odd += size_t(std::count(m.body.begin(), m.body.begin() + long(sample), '\0'));
            httpView_.cut |= m.body.size() > kMaxShown;
            if (odd * 20 > sample) {  // imagen, protobuf...: mejor en hexadecimal
                const size_t shown = std::min(m.body.size(), kMaxShown / 4);
                httpView_.cut |= shown < m.body.size();
                addHex(httpView_.lines, m.body, 0, shown, LC_Text);
            } else {
                addText(httpView_.lines, m.body, 0, kMaxShown, LC_Text);
            }
        };
        add(x.req, "--- petición ---", LC_Client);
        httpView_.lines.push_back({"", LC_Text});
        add(x.resp, "--- respuesta ---", LC_Server);
    }
    if (a.tls.decrypted) ImGui::TextColored(kGreen, "Descifrado");
    else ImGui::TextDisabled("Sin cifrar");
    ImGui::SameLine();
    if (ImGui::SmallButton("Copiar")) ImGui::SetClipboardText(joined(httpView_.lines).c_str());
    ImGui::SameLine();
    ImGui::BeginDisabled(x.resp.body.empty());
    if (ImGui::SmallButton("Guardar respuesta")) saveBytes("respuesta", ".bin", x.resp.body);
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::BeginDisabled(x.req.body.empty());
    if (ImGui::SmallButton("Guardar lo enviado")) saveBytes("peticion", ".bin", x.req.body);
    ImGui::EndDisabled();
    drawTextView("##httptext", httpView_);
    ImGui::EndChild();
}

void App::drawFlowSummary(const Analysis* a) {
    const Flow* f = a ? a->flow.get() : nullptr;
    // Si no se llegó desde "Conexiones", se reconstruye a partir de lo capturado.
    Conn c = contentConn_;
    if (!hasContentConn_) {
        if (!f) return;
        c = {};
        c.proto = f->proto;
        c.laddr = f->addr[0];
        c.raddr = f->addr[1];
        c.lport = f->port[0];
        c.rport = f->port[1];
        c.pid = f->pid;
        c.pname = f->pname;
        c.finalize();
    }
    if (a && !a->tls.problem.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Text, kVtWarn);
        ImGui::TextWrapped("%s", a->tls.problem.c_str());
        ImGui::PopStyleColor();
        if (!a->tls.decrypted && !a->tls.clientRandom.empty()) {
            ImGui::SameLine();
            if (ImGui::SmallButton("Añadir claves...")) keysRequested_ = true;
        }
    } else if (f && f->kind == "QUIC") {
        ImGui::TextColored(kVtWarn, "HTTP/3 (QUIC) va cifrado y NetAnalyzer no lo descifra. Con QUIC desactivado, el navegador usa HTTPS normal, que sí.");
    } else if (!f) {
        ImGui::TextColored(kVtWarn, !c.hasRemote() ? "Este socket no está conectado a nadie: no tiene contenido propio."
                                    : capture_.running() ? "Todavía no se ha visto ningún paquete de esta conexión."
                                                         : "No hay contenido: la captura está detenida.");
    }
    if (!beginFields("##sumfields")) return;
    const ProcIntel& proc = procIntel(c.pid, c.pname);
    if (c.pid > 0) {
        field("Proceso", (c.pname.empty() ? "?" : c.pname) + "  (PID " + std::to_string(c.pid) + ")");
        field("Servicios", proc.d.servicesLabel());
        field("Editor", proc.d.sign.label());
        field("Proceso padre", proc.d.parentLabel());
        field("Ejecutable", proc.path);
    }
    field("Protocolo", a && !a->label.empty() ? a->label + "  (" + protoName(c.proto) + ")" : std::string(protoName(c.proto)));
    if (const auto it = tracker_.live.find(keyOf(c)); it != tracker_.live.end()) {
        field("Estado", it->second.c.status);
        field("Duración", (it->second.baseline ? ">= " : "") + fmtDuration(it->second.age(viewNow())));
        if (it->second.bytes.total())
            field("Tráfico medido", "recibido " + fmtBytes(double(it->second.bytes.in)) + ", enviado " + fmtBytes(double(it->second.bytes.out)));
    } else if (f) {
        field("Estado", f->reset ? "cortada (RST)" : f->closed ? "cerrada" : "abierta");
    }
    field(f ? "Cliente" : "Local", f ? addrText(f->addr[0], f->port[0]) : fmtAddr(c.lstr, c.lport, c.laddr.family == 6));
    if (c.hasRemote()) {
        const IpAddr& ip = f ? f->addr[1] : c.raddr;
        const HostIntel& host = hostIntel(ip, ip.str());
        field(f ? "Servidor" : "Remota", f ? addrText(ip, f->port[1]) : fmtAddr(c.rstr, c.rport, c.raddr.family == 6));
        field("Nombre", host.name, kLink);
        field("Ámbito", scopeName(ipScope(ip)));
        field("Organización", orgOf(host.rep, host.vt));
        field("País", countryOf(host.rep, host.vt));
        field("Reputación", host.rep.label() + (host.rep.lists.empty() ? "" : "  (" + host.rep.lists + ")"));
    }
    if (a && a->tls.present) {
        field("Nombre pedido (SNI)", a->tls.sni, kLink);
        field("Versión de TLS", a->tls.version);
        field("Cifrado", a->tls.cipher);
        field("Aplicación (ALPN)", a->tls.alpn);
        field("Client random", f->random.empty() ? "" : toHex(f->random));
    }
    if (f) {
        field("Primer paquete", fmtClockMs(f->first));
        field("Último paquete", fmtClockMs(f->last));
        field("Enviado", fmtBytes(double(f->bytes[0])) + " en " + std::to_string(f->packets[0]) + " paquetes");
        field("Recibido", fmtBytes(double(f->bytes[1])) + " en " + std::to_string(f->packets[1]) + " paquetes");
        if (f->rtt >= 0) {
            char ms[32];
            std::snprintf(ms, sizeof ms, "%.1f ms", f->rtt * 1000);
            field("Latencia (RTT)", ms);
        }
        if (f->retransmitted) field("Retransmisiones", std::to_string(f->retransmitted));
        if (f->midstream) field("Aviso", "La captura empezó con la conexión ya abierta: falta el principio.", kVtWarn);
        if (f->truncated) field("Límite", "Conversación muy larga: solo se guarda el principio.", kVtWarn);
        if (f->gapAt[0] != Flow::kNoGap || f->gapAt[1] != Flow::kNoGap) field("Huecos", "La captura perdió algún paquete de esta conexión.", kVtWarn);
    }
    ImGui::EndTable();
    if (c.pid > 0 && ImGui::Button("Ficha del proceso...")) openProcCard(c.pid, c.pname);
}

// ------------------------------------------------------------------ claves TLS

void App::askLaunch(const std::string& exe) {
    std::snprintf(launchExe_, sizeof launchExe_, "%s", exe.c_str());
    std::snprintf(launchArgs_, sizeof launchArgs_, "%s", isBrowser(exe) ? "--disable-quic" : "");
    keysRequested_ = true;
}

void App::removeOwnKeys() {
    std::error_code ec;
    std::filesystem::remove(std::filesystem::u8path(ownKeyPath()), ec);
}

void App::drawKeys() {
    if (keysRequested_) {
        ImGui::OpenPopup("Claves TLS");
        keysRequested_ = false;
        if (keyText_.empty()) keyText_.resize(256 << 10);
    }
    ImGui::SetNextWindowSize(ImVec2(760 * scale, 0));
    if (!ImGui::BeginPopupModal("Claves TLS", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) return;
    ImGui::TextWrapped("El contenido HTTPS solo se puede leer con las claves de cada sesión, que conoce el programa que se conecta. "
                       "Navegadores, curl y otros las escriben en un archivo si se les pide, el mismo que usa Wireshark (SSLKEYLOGFILE).");
    ImGui::TextWrapped("La clave privada de un servidor (.pem) no sirve: con el cifrado actual no permite descifrar lo capturado.");

    ImGui::SeparatorText("1. Abrir un programa registrando sus claves");
    ImGui::SetNextItemWidth(-1);
    ImGui::InputTextWithHint("##exe", "Ruta del programa (también: clic derecho sobre un proceso)", launchExe_, sizeof launchExe_);
    ImGui::SetNextItemWidth(-130 * scale);
    ImGui::InputTextWithHint("##args", "Argumentos (opcional)", launchArgs_, sizeof launchArgs_);
    ImGui::SameLine();
    ImGui::BeginDisabled(!launchExe_[0]);
    if (ImGui::Button("Abrir", ImVec2(-1, 0))) {
        std::string err;
        if (!capture_.running() && Capture::installed()) toggleCapture();
        if (launchWithKeyLog(launchExe_, launchArgs_, ownKeyPath(), err)) {
            ownKeyFile_ = true;
            settings.keyFile.clear();
            ImGui::MarkIniSettingsDirty();
            inspector_.keys.setFile(ownKeyPath());
            std::snprintf(keyPath_, sizeof keyPath_, "%s", ownKeyPath().c_str());
            toast("Programa abierto: sus claves se leen solas");
            ImGui::CloseCurrentPopup();
        } else {
            toast("No se abrió: " + err, true);
        }
    }
    ImGui::EndDisabled();
    ImGui::PushStyleColor(ImGuiCol_Text, kVtWarn);
    if (isBrowser(launchExe_)) ImGui::TextWrapped("Cierra antes todas las ventanas del navegador: si ya está abierto, la nueva se une a él y no registra claves.");
    ImGui::PopStyleColor();
    ImGui::TextDisabled("Los programas que usan el TLS de Windows (PowerShell, Outlook...) no lo admiten.");

    ImGui::SeparatorText("2. Usar un archivo de claves");
    ImGui::SetNextItemWidth(-130 * scale);
    ImGui::InputTextWithHint("##keyfile", "Archivo que escribe el programa", keyPath_, sizeof keyPath_);
    ImGui::SameLine();
    if (ImGui::Button("Usar", ImVec2(-1, 0))) {
        settings.keyFile = keyPath_;
        ImGui::MarkIniSettingsDirty();
        inspector_.keys.setFile(settings.keyFile);
        inspector_.keysChanged();
    }
    if (const std::string err = inspector_.keys.error(); !err.empty() && !inspector_.keys.file().empty())
        ImGui::TextColored(kVtWarn, "%s", err.c_str());

    ImGui::SeparatorText("3. Pegar claves");
    ImGui::InputTextMultiline("##keytext", keyText_.data(), keyText_.size(), ImVec2(-1, 90 * scale));
    ImGui::TextDisabled("Una por línea: CLIENT_RANDOM <client random> <secreto>, o los *_TRAFFIC_SECRET_0 de TLS 1.3.");
    ImGui::BeginDisabled(!keyText_[0]);
    if (ImGui::Button("Añadir", ImVec2(120 * scale, 0))) {
        const size_t n = inspector_.keys.addText(keyText_.data());
        if (n) {
            keyText_[0] = 0;
            inspector_.keysChanged();
            toast(std::to_string(n) + " claves añadidas");
        } else {
            toast("No hay ninguna clave válida en el texto", true);
        }
    }
    ImGui::EndDisabled();

    ImGui::Separator();
    ImGui::AlignTextToFramePadding();
    ImGui::Text("Claves de %zu sesiones", inspector_.keys.sessions());
    ImGui::SameLine();
    if (ImGui::Button("Olvidarlas")) {
        inspector_.keys.clear();
        inspector_.keysChanged();
    }
    ImGui::SameLine(ImGui::GetWindowContentRegionMax().x - 120 * scale);
    if (ImGui::Button("Cerrar", ImVec2(120 * scale, 0)) || ImGui::IsKeyPressed(ImGuiKey_Escape)) ImGui::CloseCurrentPopup();
    ImGui::TextDisabled("Quien tenga estas claves puede leer ese tráfico. El archivo que crea NetAnalyzer se borra al cerrarlo.");
    ImGui::EndPopup();
}

// ------------------------------------------------------------------ ficha de proceso

void App::openProcCard(int pid, const std::string& name) {
    cardPid_ = pid;
    cardName_ = name;
    cardOpen_ = cardFocus_ = true;
    cardReady_ = false;
    cardAsked_ = 0;
    cardJob_.reset();
    cardCpu_ = cardCpuPct_ = -1;
}

void App::drawProcCard() {
    if (!cardOpen_) return;
    const ProcIntel& info = procIntel(cardPid_, cardName_);
    const double now = nowSeconds();
    if (const std::shared_ptr<CardJob> job = cardJob_) {
        std::lock_guard<std::mutex> lk(job->mutex);
        if (job->done) {
            const bool alive = job->extra.running;
            if (alive && cardCpu_ >= 0 && job->extra.cpuSeconds >= 0 && now > cardCpuAt_)
                cardCpuPct_ = std::max(0.0, (job->extra.cpuSeconds - cardCpu_) / (now - cardCpuAt_) * 100 / std::max(1u, std::thread::hardware_concurrency()));
            // Si ya terminó se conserva lo que se supo de él.
            if (alive || !cardReady_) card_ = std::move(job->extra);
            else card_.running = false;
            cardCpu_ = card_.cpuSeconds;
            cardCpuAt_ = now;
            cardReady_ = true;
            cardJob_.reset();
        }
    }
    if (!cardJob_ && std::fabs(now - cardAsked_) > 2 && (!cardReady_ || card_.running)) {
        cardAsked_ = now;
        cardJob_ = std::make_shared<CardJob>();
        std::thread([job = cardJob_, pid = cardPid_, path = info.path] {
            ProcExtra x = processCard(pid, path);
            std::lock_guard<std::mutex> lk(job->mutex);
            job->extra = std::move(x);
            job->done = true;
        }).detach();
    }

    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowSize(ImVec2(820 * scale, 640 * scale), ImGuiCond_Appearing);
    ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x + vp->WorkSize.x * 0.5f, vp->WorkPos.y + vp->WorkSize.y * 0.5f), ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    if (cardFocus_) ImGui::SetNextWindowFocus();
    cardFocus_ = false;
    const std::string title = (cardName_.empty() ? "Proceso" : cardName_) + "  (PID " + std::to_string(cardPid_) + ")###proccard";
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 1);
    const bool visible = ImGui::Begin(title.c_str(), &cardOpen_, ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoSavedSettings);
    ImGui::PopStyleVar();
    if (visible) {
        if (!cardReady_) ImGui::TextDisabled("Leyendo...");
        else if (!card_.running) ImGui::TextColored(kVtWarn, "Este proceso ya ha terminado.");
        if (cardReady_ && beginFields("##card")) {
            const ProcExtra& x = card_;
            field("Descripción", x.description);
            field("Producto", x.product.empty() && x.version.empty() ? "" : x.product + "  " + x.version);
            field("Editor", info.d.sign.label() + (info.d.sign.detail.empty() ? "" : ": " + info.d.sign.detail),
                  info.d.sign.st == Signature::St::Unsigned || info.d.sign.st == Signature::St::Invalid ? kVtWarn : kText);
            field("Ejecutable", info.path);
            field("Línea de comandos", x.commandLine);
            if (x.fileSize >= 0) field("Archivo", fmtBytes(double(x.fileSize)) + ", modificado el " + fmtDateTime(x.fileModified));
            field("SHA-256", info.vt.sha256);
            if (info.vt.severity() >= 0) field("VirusTotal", info.vt.label() + "  " + info.vt.verdict());
            field("Usuario", x.user);
            if (x.elevated >= 0) field("Permisos", x.elevated ? "administrador" : "normales", x.elevated ? kVtWarn : kText);
            field("Arquitectura", x.arch);
            if (x.started > 0) field("Iniciado", fmtDateTime(x.started) + "  (hace " + fmtDuration(now - x.started) + ")");
            if (x.cpuSeconds >= 0) {
                char cpu[64];
                if (cardCpuPct_ >= 0) std::snprintf(cpu, sizeof cpu, "%.1f %%  (%s en total)", cardCpuPct_, fmtDuration(x.cpuSeconds).c_str());
                else std::snprintf(cpu, sizeof cpu, "%s en total", fmtDuration(x.cpuSeconds).c_str());
                field("CPU", cpu);
            }
            if (x.memory >= 0) field("Memoria", fmtBytes(double(x.memory)) + (x.privateMemory >= 0 ? ", privada " + fmtBytes(double(x.privateMemory)) : ""));
            if (x.threads >= 0) field("Hilos", std::to_string(x.threads) + (x.handles >= 0 ? ", " + std::to_string(x.handles) + " identificadores abiertos" : ""));
            std::string up;
            for (const auto& [pid, name] : x.ancestors) up += (up.empty() ? "" : "  <  ") + name + " (" + std::to_string(pid) + ")";
            field("Lanzado por", up);
            for (size_t i = 0; i < info.d.services.size(); ++i)
                field(i ? "" : "Servicios", info.d.serviceNames[i] + "  (" + info.d.services[i] + ")");
            if (const auto it = tracker_.procs.find(cardPid_); it != tracker_.procs.end() && it->second.name == cardName_) {
                const ProcStats& p = it->second;
                field("Red", std::to_string(p.activeTcp) + " TCP activas, " + std::to_string(p.activeUdp) + " UDP, " + std::to_string(p.listening) +
                                 " en escucha, " + std::to_string(p.hosts.size()) + " hosts");
                if (p.bytes.total()) field("Tráfico medido", "recibido " + fmtBytes(double(p.bytes.in)) + ", enviado " + fmtBytes(double(p.bytes.out)));
            }
            ImGui::EndTable();
        }
        ImGui::Spacing();
        if (ImGui::Button("Ver sus conexiones")) {
            setFilter("pid:" + std::to_string(cardPid_));
            pendingTab_ = 0;
        }
        ImGui::SameLine();
        if (ImGui::Button("Ver su contenido")) {
            setFilter("pid:" + std::to_string(cardPid_));
            pendingTab_ = 7;
        }
        if (canLogKeys(info.path)) {
            ImGui::SameLine();
            if (ImGui::Button("Abrir otra vez registrando sus claves TLS...")) askLaunch(info.path);
        }
        sectionTitle("Conexiones");
        if (ImGui::BeginTable("cardconns", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp | ImGuiTableFlags_BordersOuter)) {
            ImGui::TableSetupColumn("Proto", 0, 0.7f);
            ImGui::TableSetupColumn("Local", 0, 2.4f);
            ImGui::TableSetupColumn("Remota", 0, 2.6f);
            ImGui::TableSetupColumn("Host", 0, 3.4f);
            ImGui::TableSetupColumn("Estado", 0, 1.4f);
            tableHeaders();
            std::vector<const LiveConn*> mine;
            for (const auto& [k, lc] : tracker_.live)
                if (lc.c.pid == cardPid_) mine.push_back(&lc);
            std::sort(mine.begin(), mine.end(), [](const LiveConn* l, const LiveConn* r) {
                return l->firstSeen != r->firstSeen ? l->firstSeen > r->firstSeen : l->c.lport < r->c.lport;
            });
            for (const LiveConn* lc : mine) {
                const Conn& c = lc->c;
                ImGui::TableNextRow();
                ImGui::PushID(lc);
                ImGui::TableNextColumn();
                if (ImGui::Selectable("##row", false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap)) showContent(c);
                ImGui::SetItemTooltip("Ver detalles y contenido");
                ImGui::SameLine(0, 0);
                pill(protoName(c.proto), protoColor(c.proto));
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(fmtAddr(c.lstr, c.lport, c.laddr.family == 6).c_str());
                ImGui::TableNextColumn();
                if (c.hasRemote()) ImGui::TextUnformatted(fmtAddr(c.rstr, c.rport, c.raddr.family == 6).c_str());
                ImGui::TableNextColumn();
                if (c.hasRemote()) ImGui::TextColored(kLink, "%s", hostIntel(c.raddr, c.rstr).name.c_str());
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(c.status);
                ImGui::PopID();
            }
            ImGui::EndTable();
        }
    }
    ImGui::End();
}

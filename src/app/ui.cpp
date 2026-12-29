#include "app/ui.h"

#include <algorithm>
#include <cfloat>

#include "imgui_internal.h"

float gScale = 1.0f;
ImFont* gBold = nullptr;
ImFont* gSmall = nullptr;
ImFont* gMono = nullptr;
bool gIcons = false;

ImVec4 withAlpha(const ImVec4& c, float a) { return ImVec4(c.x, c.y, c.z, a); }
float fontPx(const ImFont* f) { return f->FontSize * ImGui::GetIO().FontGlobalScale; }

std::string withIcon(const char* glyph, const char* text) {
    return gIcons ? std::string(glyph) + "  " + text : std::string(text);
}

// Interruptor en forma de "chip": punto de color + texto, resaltado cuando está activo.
bool chip(const char* label, bool* v, const ImVec4& dot) {
    const ImGuiStyle& st = ImGui::GetStyle();
    const char* end = ImGui::FindRenderedTextEnd(label);
    const ImVec2 ts = ImGui::CalcTextSize(label, end);
    const float h = ImGui::GetFrameHeight();
    const float dotW = 14 * gScale;
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const ImVec2 size(ts.x + dotW + st.FramePadding.x * 2, h);
    const bool pressed = ImGui::InvisibleButton(label, size);
    if (pressed) *v = !*v;
    const bool hov = ImGui::IsItemHovered();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 q(p.x + size.x, p.y + size.y);
    const ImU32 bg = *v ? ImGui::GetColorU32(withAlpha(kAccent, hov ? 0.20f : 0.13f))
                        : ImGui::GetColorU32(ImVec4(1, 1, 1, hov ? 0.05f : 0.0f));
    const ImU32 border = *v ? ImGui::GetColorU32(withAlpha(kAccent, 0.45f)) : ImGui::GetColorU32(ImGuiCol_Border);
    dl->AddRectFilled(p, q, bg, h * 0.5f);
    dl->AddRect(p, q, border, h * 0.5f);
    const float cx = p.x + st.FramePadding.x + 3.5f * gScale;
    dl->AddCircleFilled(ImVec2(cx, p.y + h * 0.5f), 3.5f * gScale,
                        ImGui::GetColorU32(*v ? dot : withAlpha(kMuted, 0.5f)));
    dl->AddText(ImVec2(p.x + st.FramePadding.x + dotW, p.y + (h - ts.y) * 0.5f),
                ImGui::GetColorU32(*v ? ImGuiCol_Text : ImGuiCol_TextDisabled), label, end);
    return pressed;
}

// Separador vertical fino entre grupos de controles de una misma fila.
void vSeparator() {
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float h = ImGui::GetFrameHeight();
    ImGui::GetWindowDrawList()->AddLine(ImVec2(p.x + 6 * gScale, p.y + 5 * gScale),
                                        ImVec2(p.x + 6 * gScale, p.y + h - 5 * gScale),
                                        ImGui::GetColorU32(ImGuiCol_Border));
    ImGui::Dummy(ImVec2(12 * gScale, h));
}

// Etiqueta compacta con fondo tintado (protocolo, tipo de evento...).
void pill(const char* text, const ImVec4& col) {
    ImFont* f = gSmall ? gSmall : ImGui::GetFont();
    const float fs = fontPx(f);
    const ImVec2 ts = f->CalcTextSizeA(fs, FLT_MAX, 0, text);
    const float lh = ImGui::GetTextLineHeight();
    const float padX = 6 * gScale, rh = std::min(lh, fs + 4 * gScale);
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const ImVec2 a(p.x, p.y + (lh - rh) * 0.5f), b(p.x + ts.x + padX * 2, a.y + rh);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(a, b, ImGui::GetColorU32(withAlpha(col, 0.14f)), 4 * gScale);
    dl->AddText(f, fs, ImVec2(a.x + padX, a.y + (rh - ts.y) * 0.5f), ImGui::GetColorU32(col), text);
    ImGui::Dummy(ImVec2(b.x - a.x, lh));
}

// Franja de color a la izquierda de la celda actual (marca filas nuevas o cerradas).
void rowStripe(ImU32 col) {
    ImGuiTable* t = ImGui::GetCurrentTable();
    if (!t) return;
    const ImRect r = ImGui::TableGetCellBgRect(t, t->CurrentColumn);
    ImGui::GetWindowDrawList()->AddRectFilled(r.Min, ImVec2(r.Min.x + 3 * gScale, r.Max.y), col | IM_COL32_A_MASK);
}

void tableHeaders() {
    ImGui::PushStyleColor(ImGuiCol_Text, kHeaderText);
    if (gBold) ImGui::PushFont(gBold);
    ImGui::TableHeadersRow();
    if (gBold) ImGui::PopFont();
    ImGui::PopStyleColor();
}

void sectionTitle(const char* s) {
    if (gBold) ImGui::PushFont(gBold);
    ImGui::TextUnformatted(s);
    if (gBold) ImGui::PopFont();
}

int cmpStrI(const std::string& a, const std::string& b) {
    // vacíos siempre al final al ordenar ascendente
    if (a.empty() != b.empty()) return a.empty() ? 1 : -1;
    const size_t n = std::min(a.size(), b.size());
    for (size_t i = 0; i < n; ++i) {
        const auto x = static_cast<unsigned char>(asciiLower(a[i])), y = static_cast<unsigned char>(asciiLower(b[i]));
        if (x != y) return x < y ? -1 : 1;
    }
    return cmp3(a.size(), b.size());
}

void textRight(const char* s) {
    const float w = ImGui::CalcTextSize(s).x;
    const float avail = ImGui::GetContentRegionAvail().x;
    if (avail > w) ImGui::SetCursorPosX(ImGui::GetCursorPosX() + avail - w);
    ImGui::TextUnformatted(s);
}
void textRight(const std::string& s) { textRight(s.c_str()); }
void textRightInt(long long v) { textRight(std::to_string(v)); }

void textMuted(const char* s) { ImGui::TextColored(kMuted, "%s", s); }

// Término de filtro literal, aunque el nombre lleve espacios ("System Idle").
std::string quoteTerm(const std::string& s) { return s.find(' ') == std::string::npos ? s : "\"" + s + "\""; }

// Organización y país: los da la reputación (Team Cymru) y, si no, VirusTotal.
const std::string& orgOf(const RepResult& rep, const VtResult& vt) { return rep.org.empty() ? vt.owner : rep.org; }
const std::string& countryOf(const RepResult& rep, const VtResult& vt) {
    return rep.country.empty() ? vt.country : rep.country;
}
bool takeSort(int& col, bool& asc, bool& dirty) {
    if (ImGuiTableSortSpecs* sp = ImGui::TableGetSortSpecs()) {
        if (sp->SpecsDirty) {
            if (sp->SpecsCount > 0) {
                col = int(sp->Specs[0].ColumnUserID);
                asc = sp->Specs[0].SortDirection == ImGuiSortDirection_Ascending;
            }
            sp->SpecsDirty = false;
            dirty = true;
        }
    }
    const bool r = dirty;
    dirty = false;
    return r;
}

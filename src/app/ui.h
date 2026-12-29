// Colores y piezas de dibujo que comparten las pantallas de la interfaz.
#pragma once

#include <string>

#include "core/common.h"
#include "core/reputation.h"
#include "core/virustotal.h"
#include "imgui.h"

inline const ImVec4 kTcp(0.35f, 0.62f, 1.00f, 1.0f);
inline const ImVec4 kUdp(0.95f, 0.66f, 0.30f, 1.0f);
inline const ImVec4 kGreen(0.27f, 0.75f, 0.50f, 1.0f);
inline const ImVec4 kRed(0.94f, 0.38f, 0.38f, 1.0f);
inline const ImVec4 kMuted(0.50f, 0.54f, 0.61f, 1.0f);
inline const ImVec4 kText(0.89f, 0.90f, 0.92f, 1.0f);
inline const ImVec4 kHeaderText(0.66f, 0.69f, 0.75f, 1.0f);
inline const ImVec4 kLink(0.60f, 0.74f, 0.96f, 1.0f);
inline const ImVec4 kAccent(0.30f, 0.55f, 1.00f, 1.0f);
inline const ImVec4 kViolet(0.62f, 0.52f, 0.98f, 1.0f);
inline const ImVec4 kVtBad(0.96f, 0.30f, 0.45f, 1.0f);
inline const ImVec4 kVtWarn(0.96f, 0.62f, 0.25f, 1.0f);

// Estado de dibujo que fija App::frame() en cada frame.
extern float gScale;
extern ImFont* gBold;
extern ImFont* gSmall;
extern ImFont* gMono;
extern bool gIcons;

inline const ImVec4& protoColor(Proto p) { return p == Proto::TCP ? kTcp : kUdp; }
ImVec4 withAlpha(const ImVec4& c, float a);
float fontPx(const ImFont* f);
std::string withIcon(const char* glyph, const char* text);
bool chip(const char* label, bool* v, const ImVec4& dot);  // interruptor
void vSeparator();
void pill(const char* text, const ImVec4& col);  // etiqueta compacta con fondo tintado
void rowStripe(ImU32 col);                       // marca la fila a la izquierda de la celda actual
void tableHeaders();
void sectionTitle(const char* s);
void textRight(const char* s);
void textRight(const std::string& s);
void textRightInt(long long v);
void textMuted(const char* s);
// Lee la especificación de orden de la tabla actual; true si hay que reordenar.
bool takeSort(int& col, bool& asc, bool& dirty);

template <typename T>
int cmp3(const T& a, const T& b) { return a < b ? -1 : (b < a ? 1 : 0); }
int cmpStrI(const std::string& a, const std::string& b);  // sin mayúsculas; los vacíos, al final

std::string quoteTerm(const std::string& s);  // término de filtro literal, aunque lleve espacios
const std::string& orgOf(const RepResult& rep, const VtResult& vt);
const std::string& countryOf(const RepResult& rep, const VtResult& vt);

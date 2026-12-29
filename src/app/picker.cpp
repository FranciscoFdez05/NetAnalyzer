#include "app/picker.h"

#ifdef _WIN32

#include <windows.h>
#include <dwmapi.h>

#include <algorithm>

#include "core/collector.h"

namespace {

constexpr COLORREF kFrame = RGB(76, 141, 255);  // el color de acento de la interfaz
constexpr wchar_t kClass[] = L"NetAnalyzerPicker";

int pidOf(HWND w) {
    DWORD pid = 0;
    GetWindowThreadProcessId(w, &pid);
    return int(pid);
}

// Las aplicaciones de la Tienda se ven dentro de una ventana de ApplicationFrameHost.exe: la suya es una hija.
int programOf(HWND root) {
    wchar_t cls[64] = {0};
    GetClassNameW(root, cls, 64);
    const int pid = pidOf(root);
    if (lstrcmpW(cls, L"ApplicationFrameWindow") != 0) return pid;
    struct Search { int host, found; } search{pid, pid};
    EnumChildWindows(root, [](HWND child, LPARAM p) -> BOOL {
        Search& s = *reinterpret_cast<Search*>(p);
        if (pidOf(child) == s.host) return TRUE;
        s.found = pidOf(child);
        return FALSE;
    }, LPARAM(&search));
    return search.found;
}

HFONT labelFont(HWND w) {
    return CreateFontW(-MulDiv(10, int(GetDpiForWindow(w)), 72), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                       OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
}

// Tamaño de la etiqueta con el nombre, en la esquina superior izquierda del marco.
SIZE labelSize(HWND w) {
    wchar_t text[300];
    const int n = GetWindowTextW(w, text, 300);
    HDC dc = GetDC(w);
    HFONT font = labelFont(w);
    const HGDIOBJ old = SelectObject(dc, font);
    SIZE size{};
    GetTextExtentPoint32W(dc, text, n, &size);
    SelectObject(dc, old);
    DeleteObject(font);
    ReleaseDC(w, dc);
    return {size.cx + size.cy, size.cy * 3 / 2};
}

LRESULT CALLBACK overlayProc(HWND w, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_NCHITTEST) return HTTRANSPARENT;
    if (msg != WM_PAINT) return DefWindowProcW(w, msg, wp, lp);
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(w, &ps);
    wchar_t text[300];
    const int n = GetWindowTextW(w, text, 300);
    const SIZE label = labelSize(w);
    RECT r{0, 0, label.cx, label.cy};
    HFONT font = labelFont(w);
    const HGDIOBJ old = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(255, 255, 255));
    DrawTextW(dc, text, n, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    SelectObject(dc, old);
    DeleteObject(font);
    EndPaint(w, &ps);
    return 0;
}

// Marco hueco que no recibe el ratón ni el foco.
HWND createOverlay() {
    static const ATOM cls = [] {
        WNDCLASSW wc{};
        wc.lpfnWndProc = overlayProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hbrBackground = CreateSolidBrush(kFrame);
        wc.lpszClassName = kClass;
        return RegisterClassW(&wc);
    }();
    if (!cls) return nullptr;
    HWND w = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED | WS_EX_TRANSPARENT, kClass, L"",
                             WS_POPUP, 0, 0, 0, 0, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (w) SetLayeredWindowAttributes(w, 0, 235, LWA_ALPHA);
    return w;
}

std::wstring widen(const std::string& s) {
    std::wstring out(size_t(MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0)), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), out.data(), int(out.size()));
    return out;
}

}  // namespace

bool WindowPicker::supported() { return true; }

void WindowPicker::start() {
    stop();
    self_ = GetActiveWindow();
    if (!self_) return;
    dragging_ = true;
    target_ = {};
    overlay_ = createOverlay();
    // Al fondo y no minimizada: minimizar soltaría la captura del ratón.
    SetWindowPos(HWND(self_), HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
}

WindowPicker::State WindowPicker::update() {
    if (!dragging_) return State::Idle;
    // Con Alt+Tab o un aviso del sistema se pierde el foco y también el botón: no es una elección.
    if (GetForegroundWindow() != HWND(self_) || (GetAsyncKeyState(VK_ESCAPE) & 0x8000)) {
        stop();
        return State::Cancelled;
    }
    SetCursor(LoadCursorW(nullptr, MAKEINTRESOURCEW(32515)));  // IDC_CROSS
    highlight();
    const int button = GetSystemMetrics(SM_SWAPBUTTON) ? VK_RBUTTON : VK_LBUTTON;
    if (GetAsyncKeyState(button) & 0x8000) return State::Dragging;
    stop();
    return target_.pid > 0 ? State::Picked : State::Cancelled;
}

void WindowPicker::highlight() {
    POINT pt;
    if (!GetCursorPos(&pt)) return;
    HWND root = WindowFromPoint(pt);
    if (root) root = GetAncestor(root, GA_ROOT);
    if (root && pidOf(root) == int(GetCurrentProcessId())) root = nullptr;
    if (root == HWND(hovered_)) return;
    hovered_ = root;
    target_ = {};
    HWND overlay = HWND(overlay_);
    if (!root) {
        if (overlay) ShowWindow(overlay, SW_HIDE);
        return;
    }
    target_.pid = programOf(root);
    const std::string path = processPath(target_.pid);
    target_.name = path.substr(path.find_last_of("/\\") + 1);
    if (!overlay) return;

    RECT r;  // sin la sombra ni los bordes invisibles que incluye GetWindowRect
    if (FAILED(DwmGetWindowAttribute(root, DWMWA_EXTENDED_FRAME_BOUNDS, &r, sizeof r))) GetWindowRect(root, &r);
    const int w = r.right - r.left, h = r.bottom - r.top;
    SetWindowTextW(overlay, widen((target_.name.empty() ? "Proceso" : target_.name) + "  (PID " + std::to_string(target_.pid) + ")").c_str());
    SetWindowPos(overlay, HWND_TOPMOST, r.left, r.top, w, h, SWP_NOACTIVATE);
    const int t = std::max(3, int(GetDpiForWindow(overlay)) * 4 / 96);
    const SIZE label = labelSize(overlay);
    HRGN region = CreateRectRgn(0, 0, w, h), hole = CreateRectRgn(t, t, w - t, h - t), tag = CreateRectRgn(0, 0, label.cx, label.cy);
    CombineRgn(region, region, hole, RGN_DIFF);
    CombineRgn(region, region, tag, RGN_OR);
    DeleteObject(hole);
    DeleteObject(tag);
    SetWindowRgn(overlay, region, FALSE);  // la región pasa a ser del sistema
    ShowWindow(overlay, SW_SHOWNOACTIVATE);
    InvalidateRect(overlay, nullptr, TRUE);
}

void WindowPicker::stop() {
    if (overlay_) DestroyWindow(HWND(overlay_));
    overlay_ = hovered_ = nullptr;
    if (!dragging_) return;
    dragging_ = false;
    // Vuelve delante sin quitarle el foco a otra ventana si mientras tanto lo ha tomado.
    SetWindowPos(HWND(self_), HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
}

#else

bool WindowPicker::supported() { return false; }
void WindowPicker::start() {}
WindowPicker::State WindowPicker::update() { return State::Idle; }
void WindowPicker::stop() {}
void WindowPicker::highlight() {}

#endif

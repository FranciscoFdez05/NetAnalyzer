// Elegir un programa arrastrando una mira hasta su ventana, como en Process Explorer. Solo Windows: Wayland no deja
// saber qué ventana hay bajo el puntero y macOS exige permisos de accesibilidad.
#pragma once

#include <string>

class WindowPicker {
public:
    struct Target { int pid = -1; std::string name; };
    enum class State { Idle, Dragging, Picked, Cancelled };

    WindowPicker() = default;
    ~WindowPicker() { stop(); }
    WindowPicker(const WindowPicker&) = delete;
    WindowPicker& operator=(const WindowPicker&) = delete;

    static bool supported();
    // Al empezar el arrastre, con el botón del ratón pulsado: aparta la ventana de NetAnalyzer para ver las demás.
    void start();
    // Una vez por frame mientras se arrastra: resalta la ventana bajo el puntero. Picked y Cancelled salen una sola
    // vez; en Picked, target() es el programa elegido.
    State update();
    bool dragging() const { return dragging_; }
    const Target& target() const { return target_; }

private:
    void stop();
    void highlight();

    bool dragging_ = false;
    Target target_;
    // HWND, sin arrastrar windows.h a la interfaz
    void* self_ = nullptr;
    void* hovered_ = nullptr;
    void* overlay_ = nullptr;
};

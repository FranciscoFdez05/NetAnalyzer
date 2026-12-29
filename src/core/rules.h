// Reglas del usuario: un filtro con nombre que puede avisar cuando aparece una conexión que lo cumple,
// silenciar avisos o ser solo un filtro guardado.
#pragma once

#include <string>
#include <string_view>

#include "core/filter.h"

struct Rule {
    enum class Action : uint8_t { Saved = 0, Alert = 1, Mute = 2 };
    Action action = Action::Alert;
    bool enabled = true;
    std::string name;
    std::string text;  // el filtro tal como lo escribió el usuario
    Filter filter;     // `text` ya analizado

    // Quita espacios sobrantes y caracteres de control y analiza el filtro. false si el filtro está
    // vacío: casaría con todo (avisaría de cada conexión o silenciaría todas las alertas).
    bool prepare();

    // Una línea de texto para el archivo de ajustes: "1|1|nombre<TAB>filtro".
    std::string serialize() const;
    static bool parse(std::string_view line, Rule& out);
};

const char* ruleActionName(Rule::Action a);

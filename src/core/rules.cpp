#include "core/rules.h"

namespace {

std::string clean(const std::string& s) {
    std::string out;
    for (char c : s) out += static_cast<unsigned char>(c) < 0x20 ? ' ' : c;
    const size_t a = out.find_first_not_of(' ');
    if (a == std::string::npos) return {};
    return out.substr(a, out.find_last_not_of(' ') - a + 1);
}

}  // namespace

bool Rule::prepare() {
    name = clean(name);
    text = clean(text);
    if (name.empty()) name = text;
    filter.parse(text);
    return !filter.empty();
}

std::string Rule::serialize() const {
    return std::to_string(int(action)) + "|" + (enabled ? "1" : "0") + "|" + name + "\t" + text;
}

bool Rule::parse(std::string_view line, Rule& out) {
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.remove_suffix(1);
    const size_t tab = line.find('\t');
    if (line.size() < 4 || line[0] < '0' || line[0] > '2' || line[1] != '|' || line[3] != '|' ||
        tab == std::string_view::npos)
        return false;
    out = Rule{};
    out.action = Action(line[0] - '0');
    out.enabled = line[2] == '1';
    out.name = std::string(line.substr(4, tab - 4));
    out.text = std::string(line.substr(tab + 1));
    return out.prepare();
}

const char* ruleActionName(Rule::Action a) {
    switch (a) {
        case Rule::Action::Alert: return "Avisar";
        case Rule::Action::Mute: return "Silenciar";
        default: return "Solo filtro";
    }
}

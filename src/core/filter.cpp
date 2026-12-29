#include "core/filter.h"

#include "core/common.h"

namespace {

struct Alias { std::string_view name; Field field; };
constexpr Alias kAliases[] = {
    {"proto", Field::Proto},     {"proc", Field::Proc},       {"proceso", Field::Proc},  {"pid", Field::Pid},
    {"ip", Field::Ip},           {"puerto", Field::Port},     {"port", Field::Port},     {"host", Field::Host},
    {"dominio", Field::Host},    {"servicio", Field::Service}, {"service", Field::Service}, {"estado", Field::State},
    {"state", Field::State},     {"org", Field::Org},         {"pais", Field::Country},  {"país", Field::Country},
    {"country", Field::Country}, {"ruta", Field::Path},       {"path", Field::Path},
    {"firma", Field::Signer},    {"editor", Field::Signer},   {"padre", Field::Parent},  {"parent", Field::Parent},
    {"arbol", Field::Tree},      {"árbol", Field::Tree},      {"tree", Field::Tree},
};

}  // namespace

void FilterRow::add(Field f, std::string_view value) {
    if (value.empty()) return;
    if (!text_.empty()) text_ += '\n';  // separador: un término nunca casa a caballo entre dos campos
    parts_.push_back({f, uint32_t(text_.size()), uint32_t(value.size())});
    for (char c : value) text_ += asciiLower(c);
}

void Filter::parse(std::string_view text) {
    terms_.clear();
    size_t i = 0;
    while (i < text.size()) {
        if (text[i] == ' ') {
            ++i;
            continue;
        }
        Term t{Field::Any, false, {}};
        bool quoted = false, wasQuoted = false;
        size_t colon = std::string::npos;  // primer ':' fuera de comillas
        for (; i < text.size() && (quoted || text[i] != ' '); ++i) {
            if (text[i] == '"') {
                quoted = !quoted;
                wasQuoted = true;
                continue;
            }
            if (text[i] == ':' && !wasQuoted && colon == std::string::npos) colon = t.value.size();
            t.value += asciiLower(text[i]);
        }
        if (t.value.size() > 1 && t.value[0] == '-') {
            t.exclude = true;
            t.value.erase(0, 1);
            if (colon != std::string::npos) --colon;
        }
        if (colon != std::string::npos) {  // si no es un campo conocido ("1.2.3.4:443", "::1") es texto libre
            const std::string name = t.value.substr(0, colon);
            for (const Alias& a : kAliases) {
                if (a.name != name) continue;
                t.field = a.field;
                t.value.erase(0, colon + 1);
                if (!t.value.empty() && t.value[0] == '=') {
                    t.exact = true;
                    t.value.erase(0, 1);
                }
                break;
            }
        }
        if (!t.value.empty()) terms_.push_back(std::move(t));  // "puerto:" a medio escribir no filtra
    }
}

bool Filter::contains(const FilterRow& row, const Term& t) {
    if (t.field == Field::Any) return row.text_.find(t.value) != std::string::npos;
    const bool exact = t.exact || t.field == Field::Pid || t.field == Field::Tree || t.field == Field::Port;
    for (const FilterRow::Part& p : row.parts_) {
        if (p.field != t.field) continue;
        const std::string_view v = std::string_view(row.text_).substr(p.pos, p.len);
        if (exact ? v == t.value : v.find(t.value) != std::string_view::npos) return true;
    }
    return false;
}

bool Filter::excludes(Field f) const {
    for (const Term& t : terms_)
        if (t.exclude && (t.field == f || t.field == Field::Any)) return true;
    return false;
}

bool Filter::match(const FilterRow& row) const {
    for (const Term& t : terms_)
        if (contains(row, t) == t.exclude) return false;
    return true;
}

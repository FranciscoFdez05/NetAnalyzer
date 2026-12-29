// Filtro global de las tablas. Varios términos separados por espacios se combinan (Y):
//   chrome 443          texto libre en cualquier columna
//   -texto              excluye
//   "con espacios"      término literal
//   puerto:443 proc:chrome -estado:TIME_WAIT     solo en ese campo (pid, arbol y puerto, valor exacto)
//   arbol:1234         el proceso con ese PID y todos los que cuelgan de él
//   ip:=1.2.3.4         valor exacto en cualquier campo
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

enum class Field : uint8_t { Any, Proto, Proc, Pid, Ip, Port, Host, Service, State, Org, Country, Path, Signer, Parent, Tree };

// Texto de una fila, ya en minúsculas. Se reutiliza entre filas para no reservar memoria en cada una.
class FilterRow {
public:
    void clear() {
        text_.clear();
        parts_.clear();
    }
    void add(Field f, std::string_view value);

private:
    friend class Filter;
    struct Part { Field field; uint32_t pos, len; };
    std::string text_;
    std::vector<Part> parts_;
};

class Filter {
public:
    void parse(std::string_view text);
    bool empty() const { return terms_.empty(); }
    bool match(const FilterRow& row) const;
    // Hay algún término que excluye por ese campo (o en cualquier columna). Un dato que aún no ha llegado
    // cumpliría la exclusión por estar vacío.
    bool excludes(Field f) const;

private:
    struct Term { Field field; bool exclude; std::string value; bool exact = false; };
    static bool contains(const FilterRow& row, const Term& t);
    std::vector<Term> terms_;
};

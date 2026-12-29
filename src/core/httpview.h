// Convierte el contenido en claro de una conexión en peticiones y respuestas HTTP legibles (1.x y HTTP/2).
#pragma once

#include <string>
#include <utility>
#include <vector>

struct Chunk;

using HttpHeaders = std::vector<std::pair<std::string, std::string>>;

struct HttpMessage {
    bool present = false;
    std::string line;       // línea inicial; en HTTP/2, reconstruida
    HttpHeaders headers;
    std::string body;       // sin trocear y descomprimido, si se pudo
    size_t wireBody = 0;    // bytes del cuerpo tal como viajó
    bool complete = false;
    std::string note;       // "gzip descomprimido", "comprimido con br: no se puede mostrar"...

    std::string header(const std::string& lowerName) const;
};

struct HttpExchange {
    double ts = 0, tsEnd = 0;  // petición y fin de la respuesta (0 si no ha llegado)
    int stream = 0;            // HTTP/2
    std::string method, url;
    int status = 0;
    HttpMessage req, resp;
};

// `data`: contenido en claro de cada sentido (0 = cliente). Vacío si no es HTTP.
std::vector<HttpExchange> parseHttp(const std::string (&data)[2], const std::vector<Chunk>& chunks);

// Descompresor de cabeceras de HTTP/2 (RFC 7541). Hay uno por sentido y recuerda lo anterior.
class Hpack {
public:
    bool decode(const std::string& block, HttpHeaders& out);  // false si el bloque no es válido

private:
    bool entry(size_t index, std::pair<std::string, std::string>& out) const;
    void insert(const std::string& name, const std::string& value);
    void shrink();
    std::vector<std::pair<std::string, std::string>> table_;  // la más reciente, delante
    size_t size_ = 0, max_ = 4096;
};

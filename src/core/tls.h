// Descifra TLS 1.2 y 1.3 ya capturado con las claves de sesión que exportan los propios programas (formato
// NSS, el de la variable SSLKEYLOGFILE), igual que Wireshark. Sin esas claves el contenido no se puede leer.
#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

struct Flow;
struct Chunk;

struct ClientHello {
    std::string random, sni;
    std::vector<std::string> alpn;
};
bool looksLikeTls(const std::string& data);
bool parseClientHello(const std::string& data, ClientHello& out);  // false si no lo es o está incompleto

// Claves de sesión: pegadas a mano o leídas de un archivo que otro programa sigue escribiendo.
class KeyLog {
public:
    size_t addText(const std::string& text);  // devuelve cuántas líneas válidas había
    void setFile(const std::string& path);    // "" para dejar de leerlo
    bool poll();                              // lee lo que se haya añadido; true si hay claves nuevas
    void clear();

    bool has(const std::string& clientRandom) const;
    std::string find(const std::string& label, const std::string& clientRandom) const;  // "" si no está
    size_t sessions() const;
    std::string file() const;
    std::string error() const;  // si no se puede leer el archivo

private:
    size_t addLines(const std::string& text);

    static constexpr size_t kMaxSessions = 100000;
    mutable std::mutex mutex_;
    std::unordered_map<std::string, std::unordered_map<std::string, std::string>> keys_;  // random -> etiqueta -> secreto
    std::string path_, partial_, error_;
    uint64_t offset_ = 0;
};

struct TlsInfo {
    bool present = false;
    bool decrypted = false;    // se ha descifrado al menos un registro
    std::string version, cipher, sni, alpn;
    std::string clientRandom;
    std::string problem;       // por qué no se ve (todo) el contenido, o ""
    std::string plain[2];      // contenido en claro por sentido
    std::vector<Chunk> chunks;
};
TlsInfo decryptTls(const Flow& f, const KeyLog& keys);

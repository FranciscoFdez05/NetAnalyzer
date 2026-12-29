// Historial de conexiones en disco (SQLite). Está desactivado por defecto: guarda a qué se conecta el equipo.
// No se anota cada conexión sino un resumen por hora, programa y destino, así el archivo se queda pequeño.
#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "core/common.h"

struct sqlite3;

struct HistoryRow {
    std::string proc, path, ip, host, org, country;
    int port = 0;
    Proto proto = Proto::TCP;
    double first = 0, last = 0;
    int64_t count = 0;         // conexiones abiertas
    int64_t in = 0, out = 0;   // bytes, si se está midiendo el tráfico
};

// Acceso directo a la base de datos, sin hilos (lo usan History y los tests).
class HistoryDb {
public:
    // Un programa tiene que llevar al menos este tiempo en el historial para avisar de un país nuevo: al
    // principio todos lo son.
    static constexpr double kLearning = 24 * 3600.0;

    ~HistoryDb() { close(); }
    bool open(const std::string& path);
    void close();
    bool isOpen() const { return db_ != nullptr; }
    // Suma las filas al resumen de la hora de cada `last`. En `newCountries` deja las que llevan a un programa ya
    // conocido a un país con el que nunca había hablado (según lo que quede en el historial).
    bool write(const std::vector<HistoryRow>& rows, std::vector<HistoryRow>* newCountries);
    // Destinos con actividad desde `from`, los más recientes primero. Pide uno más para saber si hay más.
    bool query(double from, size_t limit, std::vector<HistoryRow>& out);
    bool purge(double before);
    bool clear();
    std::string error() const;

private:
    bool exec(const char* sql);
    sqlite3* db_ = nullptr;
    std::string openError_;
};

// La base de datos con su propio hilo, para no detener la interfaz.
class History {
public:
    static constexpr size_t kMaxRows = 20000;
    struct Status { bool exists = false; uint64_t bytes = 0; std::string error; };

    explicit History(std::string path);
    ~History();  // termina de escribir lo pendiente
    History(const History&) = delete;
    History& operator=(const History&) = delete;

    void configure(bool record, int keepDays);
    void add(std::vector<HistoryRow> rows);  // se ignora si no se está grabando
    void query(double from);                 // el resultado llega por takeResult()
    void clear();
    bool takeResult(std::vector<HistoryRow>& out, bool& truncated);
    std::vector<HistoryRow> takeNewCountries();
    Status status() const;
    uint64_t generation() const { return generation_; }

private:
    void post(std::function<void()> job);
    void run();
    bool ensureOpen(bool create);
    void maintain();
    void updateStatus(bool ok);

    const std::string path_;
    HistoryDb db_;              // solo desde el hilo
    int keepDays_ = 30;         // solo desde el hilo
    double lastPurge_ = 0;      // solo desde el hilo
    std::atomic<bool> record_{false};

    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<std::function<void()>> jobs_;
    bool stop_ = false;
    bool queryPending_ = false;
    Status status_;
    std::vector<HistoryRow> result_, newCountries_;
    bool hasResult_ = false, truncated_ = false;
    std::atomic<uint64_t> generation_{1};
    std::thread thread_;  // el último: arranca cuando lo demás ya existe
};

#include "core/history.h"

#include <sqlite3.h>

#include <cmath>
#include <filesystem>
#include <unordered_map>

namespace {

// Sentencia preparada que se libera sola.
class Stmt {
public:
    Stmt(sqlite3* db, const char* sql) { sqlite3_prepare_v2(db, sql, -1, &s_, nullptr); }
    ~Stmt() { sqlite3_finalize(s_); }
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
    explicit operator bool() const { return s_ != nullptr; }
    void bind(int i, const std::string& v) { sqlite3_bind_text(s_, i, v.data(), int(v.size()), SQLITE_TRANSIENT); }
    void bind(int i, int64_t v) { sqlite3_bind_int64(s_, i, v); }
    void bind(int i, double v) { sqlite3_bind_double(s_, i, v); }
    int step() { return sqlite3_step(s_); }
    void reset() { sqlite3_reset(s_); }
    std::string text(int c) const {
        const auto* p = reinterpret_cast<const char*>(sqlite3_column_text(s_, c));
        return p ? std::string(p, size_t(sqlite3_column_bytes(s_, c))) : std::string();
    }
    int64_t integer(int c) const { return sqlite3_column_int64(s_, c); }
    double real(int c) const { return sqlite3_column_double(s_, c); }
    bool isNull(int c) const { return sqlite3_column_type(s_, c) == SQLITE_NULL; }

private:
    sqlite3_stmt* s_ = nullptr;
};

}  // namespace

// ------------------------------------------------------------------ HistoryDb

bool HistoryDb::exec(const char* sql) { return sqlite3_exec(db_, sql, nullptr, nullptr, nullptr) == SQLITE_OK; }

std::string HistoryDb::error() const { return db_ ? sqlite3_errmsg(db_) : openError_; }

void HistoryDb::close() {
    if (db_) sqlite3_close(db_);
    db_ = nullptr;
}

bool HistoryDb::open(const std::string& path) {
    close();
    if (sqlite3_open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK) {
        openError_ = db_ ? sqlite3_errmsg(db_) : "sin memoria";
        close();
        return false;
    }
#ifndef _WIN32
    // Solo para el usuario (en Windows ya lo garantiza la carpeta AppData).
    std::error_code ec;
    std::filesystem::permissions(path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, ec);
#endif
    sqlite3_busy_timeout(db_, 3000);  // puede haber dos NetAnalyzer abiertos
    // secure_delete: lo borrado se sobrescribe, no queda recuperable dentro del archivo.
    if (exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA secure_delete=ON;"
             "CREATE TABLE IF NOT EXISTS visits("
             " hour INTEGER NOT NULL, proc TEXT NOT NULL, path TEXT NOT NULL, ip TEXT NOT NULL, port INTEGER NOT NULL,"
             " proto INTEGER NOT NULL, host TEXT NOT NULL, org TEXT NOT NULL, country TEXT NOT NULL,"
             " first REAL NOT NULL, last REAL NOT NULL, count INTEGER NOT NULL,"
             " bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL,"
             " PRIMARY KEY(hour, proc, path, ip, port, proto)) WITHOUT ROWID;"
             "CREATE INDEX IF NOT EXISTS visits_country ON visits(proc, country);"
             "PRAGMA user_version=1;"))
        return true;
    openError_ = sqlite3_errmsg(db_);
    close();
    return false;
}

bool HistoryDb::write(const std::vector<HistoryRow>& rows, std::vector<HistoryRow>* newCountries) {
    if (!db_) return false;
    if (rows.empty()) return true;
    if (!exec("BEGIN IMMEDIATE")) return false;
    bool ok = true;
    std::vector<HistoryRow> found;
    {
        Stmt known(db_, "SELECT 1 FROM visits WHERE proc=?1 AND country=?2 LIMIT 1");
        Stmt since(db_, "SELECT MIN(first) FROM visits WHERE proc=?1");
        Stmt put(db_,
                 "INSERT INTO visits VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)"
                 " ON CONFLICT(hour, proc, path, ip, port, proto) DO UPDATE SET"
                 " first=MIN(first, excluded.first), last=MAX(last, excluded.last), count=count+excluded.count,"
                 " bytes_in=bytes_in+excluded.bytes_in, bytes_out=bytes_out+excluded.bytes_out,"
                 " host=CASE excluded.host WHEN '' THEN host ELSE excluded.host END,"
                 " org=CASE excluded.org WHEN '' THEN org ELSE excluded.org END,"
                 " country=CASE excluded.country WHEN '' THEN country ELSE excluded.country END");
        ok = known && since && put;
        std::unordered_map<std::string, double> sinceCache;
        for (const HistoryRow& r : rows) {
            if (!ok) break;
            if (newCountries && !r.country.empty() && !r.proc.empty()) {
                auto [it, fresh] = sinceCache.try_emplace(r.proc, 0.0);
                if (fresh) {
                    since.reset();
                    since.bind(1, r.proc);
                    it->second = since.step() == SQLITE_ROW && !since.isNull(0) ? since.real(0) : r.last;
                    since.reset();
                }
                if (r.last - it->second >= kLearning) {
                    known.reset();
                    known.bind(1, r.proc);
                    known.bind(2, r.country);
                    if (known.step() == SQLITE_DONE) found.push_back(r);
                    known.reset();
                }
            }
            put.reset();
            put.bind(1, int64_t(std::floor(r.last / 3600)));
            put.bind(2, r.proc);
            put.bind(3, r.path);
            put.bind(4, r.ip);
            put.bind(5, int64_t(r.port));
            put.bind(6, int64_t(r.proto));
            put.bind(7, r.host);
            put.bind(8, r.org);
            put.bind(9, r.country);
            put.bind(10, r.first);
            put.bind(11, r.last);
            put.bind(12, r.count);
            put.bind(13, r.in);
            put.bind(14, r.out);
            ok = put.step() == SQLITE_DONE;
        }
    }
    if (!ok || !exec("COMMIT")) {
        openError_ = sqlite3_errmsg(db_);
        exec("ROLLBACK");
        return false;
    }
    if (newCountries) newCountries->insert(newCountries->end(), found.begin(), found.end());
    return true;
}

bool HistoryDb::query(double from, size_t limit, std::vector<HistoryRow>& out) {
    if (!db_) return false;
    Stmt q(db_,
           "SELECT proc, path, ip, port, proto, MAX(host), MAX(org), MAX(country), MIN(first), MAX(last), SUM(count),"
           " SUM(bytes_in), SUM(bytes_out) FROM visits WHERE hour>=?1 AND last>=?2"
           " GROUP BY proc, path, ip, port, proto ORDER BY MAX(last) DESC LIMIT ?3");
    if (!q) return false;
    q.bind(1, int64_t(std::floor(from / 3600)));
    q.bind(2, from);
    q.bind(3, int64_t(limit));
    int rc;
    while ((rc = q.step()) == SQLITE_ROW) {
        HistoryRow r;
        r.proc = q.text(0);
        r.path = q.text(1);
        r.ip = q.text(2);
        r.port = int(q.integer(3));
        r.proto = q.integer(4) ? Proto::UDP : Proto::TCP;
        r.host = q.text(5);
        r.org = q.text(6);
        r.country = q.text(7);
        r.first = q.real(8);
        r.last = q.real(9);
        r.count = q.integer(10);
        r.in = q.integer(11);
        r.out = q.integer(12);
        out.push_back(std::move(r));
    }
    return rc == SQLITE_DONE;
}

bool HistoryDb::purge(double before) {
    if (!db_) return false;
    Stmt d(db_, "DELETE FROM visits WHERE hour<?1");
    if (!d) return false;
    d.bind(1, int64_t(std::floor(before / 3600)));
    return d.step() == SQLITE_DONE;
}

bool HistoryDb::clear() {
    // VACUUM reduce el archivo; el checkpoint vacía además el registro -wal, donde quedarían copias.
    return db_ && exec("DELETE FROM visits") && exec("VACUUM") && exec("PRAGMA wal_checkpoint(TRUNCATE)");
}

// ------------------------------------------------------------------ History

History::History(std::string path) : path_(std::move(path)), thread_([this] { run(); }) {
    // Si quedó un historial de antes se abre aunque ya no se grabe: se puede consultar, y sigue caducando.
    post([this] {
        ensureOpen(false);
        updateStatus(true);
    });
}

History::~History() {
    {
        std::lock_guard<std::mutex> lk(mutex_);
        stop_ = true;
    }
    cv_.notify_all();
    thread_.join();
}

void History::post(std::function<void()> job) {
    {
        std::lock_guard<std::mutex> lk(mutex_);
        jobs_.push_back(std::move(job));
    }
    cv_.notify_all();
}

void History::run() {
    for (;;) {
        std::function<void()> job;
        {
            std::unique_lock<std::mutex> lk(mutex_);
            cv_.wait(lk, [this] { return stop_ || !jobs_.empty(); });
            if (jobs_.empty()) return;  // al salir se termina antes la cola
            job = std::move(jobs_.front());
            jobs_.pop_front();
        }
        job();
    }
}

bool History::ensureOpen(bool create) {
    if (db_.isOpen()) return true;
    std::error_code ec;
    if (!create && !std::filesystem::exists(std::filesystem::u8path(path_), ec)) return false;
    return db_.open(path_);
}

void History::maintain() {
    const double now = nowSeconds();
    if (!db_.isOpen() || std::fabs(now - lastPurge_) < 3600) return;
    lastPurge_ = now;
    db_.purge(now - keepDays_ * 86400.0);
}

void History::updateStatus(bool ok) {
    Status s;
    s.exists = db_.isOpen();
    if (!ok) s.error = db_.error();
    std::error_code ec;
    for (const char* suffix : {"", "-wal"}) {
        const auto n = std::filesystem::file_size(std::filesystem::u8path(path_ + suffix), ec);
        if (!ec) s.bytes += n;
    }
    std::lock_guard<std::mutex> lk(mutex_);
    const bool changed = s.exists != status_.exists || s.error != status_.error;
    status_ = std::move(s);
    if (changed) ++generation_;
}

void History::configure(bool record, int keepDays) {
    record_ = record;
    post([this, record, keepDays] {
        if (keepDays != keepDays_) lastPurge_ = 0;
        keepDays_ = keepDays;
        const bool ok = !record || ensureOpen(true);
        maintain();
        updateStatus(ok);
    });
}

void History::add(std::vector<HistoryRow> rows) {
    if (!record_ || rows.empty()) return;
    post([this, rows = std::move(rows)] {
        std::vector<HistoryRow> fresh;
        const bool ok = ensureOpen(true) && db_.write(rows, &fresh);
        maintain();
        updateStatus(ok);
        if (fresh.empty()) return;
        std::lock_guard<std::mutex> lk(mutex_);
        newCountries_.insert(newCountries_.end(), fresh.begin(), fresh.end());
        ++generation_;
    });
}

void History::query(double from) {
    {
        std::lock_guard<std::mutex> lk(mutex_);
        if (queryPending_) return;
        queryPending_ = true;
    }
    post([this, from] {
        maintain();
        std::vector<HistoryRow> rows;
        const bool ok = !db_.isOpen() || db_.query(from, kMaxRows + 1, rows);
        if (!ok) updateStatus(false);
        std::lock_guard<std::mutex> lk(mutex_);
        queryPending_ = false;
        truncated_ = rows.size() > kMaxRows;
        if (truncated_) rows.resize(kMaxRows);
        result_ = std::move(rows);
        hasResult_ = true;
        ++generation_;
    });
}

void History::clear() {
    post([this] {
        const bool ok = !db_.isOpen() || db_.clear();
        updateStatus(ok);
        std::lock_guard<std::mutex> lk(mutex_);
        if (ok) {
            result_.clear();
            truncated_ = false;
            hasResult_ = true;
        }
        ++generation_;
    });
}

bool History::takeResult(std::vector<HistoryRow>& out, bool& truncated) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!hasResult_) return false;
    hasResult_ = false;
    out = std::move(result_);
    result_.clear();
    truncated = truncated_;
    return true;
}

std::vector<HistoryRow> History::takeNewCountries() {
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<HistoryRow> out;
    out.swap(newCountries_);
    return out;
}

History::Status History::status() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return status_;
}

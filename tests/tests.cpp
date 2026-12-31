// Tests de NetAnalyzer (sin dependencias ni red). Se ejecutan con:  ctest --test-dir build -C Release
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

#include "core/beacon.h"
#include "core/collector.h"
#include "core/capture.h"
#include "core/common.h"
#include "core/crypto.h"
#include "core/filter.h"
#include "core/flow.h"
#include "core/history.h"
#include "core/httpview.h"
#include "core/inflate.h"
#include "core/inspector.h"
#include "core/netcontrol.h"
#include "core/procinfo.h"
#include "core/reputation.h"
#include "core/rules.h"
#include "core/sha256.h"
#include "core/tls.h"
#include "core/tracker.h"
#include "core/traffic.h"
#include "core/updater.h"
#include "core/virustotal.h"
#include "tls_fixtures.h"

static int g_checks = 0, g_failures = 0;

#define CHECK(cond)                                                                   \
    do {                                                                              \
        ++g_checks;                                                                   \
        if (!(cond)) {                                                                \
            ++g_failures;                                                             \
            std::cout << "  FALLO " << __FILE__ << ":" << __LINE__ << "  " #cond "\n"; \
        }                                                                             \
    } while (0)

#define CHECK_EQ(a, b)                                                                              \
    do {                                                                                            \
        ++g_checks;                                                                                 \
        const auto va_ = (a);                                                                       \
        const auto vb_ = (b);                                                                       \
        if (!(va_ == vb_)) {                                                                        \
            ++g_failures;                                                                           \
            std::cout << "  FALLO " << __FILE__ << ":" << __LINE__ << "  " #a " == " #b "\n"        \
                      << "        obtenido: '" << va_ << "'  esperado: '" << vb_ << "'\n";          \
        }                                                                                           \
    } while (0)

static IpAddr ip(const char* s) {
    uint8_t b[16] = {0};
    if (inet_pton(AF_INET, s, b) == 1) return IpAddr::fromV4(b);
    inet_pton(AF_INET6, s, b);
    return IpAddr::fromV6(b);
}

static Conn mk(Proto p, const char* l, uint16_t lp, const char* r, uint16_t rp, const char* st, int pid,
               const char* name) {
    Conn c;
    c.proto = p;
    c.laddr = ip(l);
    c.lport = lp;
    c.raddr = ip(r);
    c.rport = rp;
    c.status = st;
    c.pid = pid;
    c.pname = name;
    c.finalize();
    return c;
}

// ------------------------------------------------------------------ common

static void testCommon() {
    std::cout << "common\n";
    CHECK_EQ(ip("192.168.1.10").str(), std::string("192.168.1.10"));
    CHECK_EQ(ip("2001:db8::1").str(), std::string("2001:db8::1"));
    CHECK_EQ(ip("::ffff:10.0.0.1").str(), std::string("::ffff:10.0.0.1"));
    CHECK(ip("0.0.0.0").isUnspecified());
    CHECK(ip("::").isUnspecified());
    CHECK(IpAddr().isUnspecified());
    CHECK(!ip("1.1.1.1").isUnspecified());
    CHECK(ip("::ffff:1.2.3.4").isV4Mapped());

    CHECK(ipScope(ip("127.0.0.1")) == Scope::Loopback);
    CHECK(ipScope(ip("::1")) == Scope::Loopback);
    CHECK(ipScope(ip("10.1.2.3")) == Scope::Private);
    CHECK(ipScope(ip("172.16.0.1")) == Scope::Private);
    CHECK(ipScope(ip("172.31.255.255")) == Scope::Private);
    CHECK(ipScope(ip("172.32.0.1")) == Scope::Public);
    CHECK(ipScope(ip("192.168.0.1")) == Scope::Private);
    CHECK(ipScope(ip("100.64.0.1")) == Scope::Private);  // CGNAT
    CHECK(ipScope(ip("169.254.1.1")) == Scope::LinkLocal);
    CHECK(ipScope(ip("224.0.0.251")) == Scope::Multicast);
    CHECK(ipScope(ip("8.8.8.8")) == Scope::Public);
    CHECK(ipScope(ip("fe80::1")) == Scope::LinkLocal);
    CHECK(ipScope(ip("fd12:3456::1")) == Scope::Private);
    CHECK(ipScope(ip("ff02::fb")) == Scope::Multicast);
    CHECK(ipScope(ip("2001:4860:4860::8888")) == Scope::Public);
    CHECK(ipScope(ip("::ffff:10.0.0.1")) == Scope::Private);
    CHECK(ipScope(ip("0.0.0.0")) == Scope::None);

    CHECK_EQ(fmtDuration(-1), std::string("—"));
    CHECK_EQ(fmtDuration(0.25), std::string("250 ms"));
    CHECK_EQ(fmtDuration(5), std::string("5.0 s"));
    CHECK_EQ(fmtDuration(125), std::string("2m 05s"));
    CHECK_EQ(fmtDuration(3700), std::string("1h 01m"));
    CHECK_EQ(fmtAddr("1.2.3.4", 443, false), std::string("1.2.3.4:443"));
    CHECK_EQ(fmtAddr("::1", 80, true), std::string("[::1]:80"));
    CHECK_EQ(fmtAddr("", 0, false), std::string("*:*"));

    CHECK_EQ(std::string(serviceName(443, Proto::TCP)), std::string("https"));
    CHECK_EQ(std::string(serviceName(443, Proto::UDP)), std::string("quic"));
    CHECK_EQ(std::string(serviceName(53, Proto::UDP)), std::string("dns"));
    CHECK_EQ(std::string(serviceName(50000, Proto::TCP)), std::string(""));

    CHECK_EQ(baseDomain("lhr25s34-in-f14.1e100.net"), std::string("1e100.net"));
    CHECK_EQ(baseDomain("www.bbc.co.uk"), std::string("bbc.co.uk"));
    CHECK_EQ(baseDomain("static.example.com.ar"), std::string("example.com.ar"));
    CHECK_EQ(baseDomain("localhost"), std::string("localhost"));
    CHECK_EQ(baseDomain("1.2.3.4"), std::string("1.2.3.4"));
    CHECK_EQ(toLower("VivAldi.EXE"), std::string("vivaldi.exe"));

    // TCP: el PID no forma parte de la clave (Windows lo cambia a 0 en TIME_WAIT); UDP: sí.
    const Conn a = mk(Proto::TCP, "10.0.0.2", 5000, "1.1.1.1", 443, "ESTABLISHED", 100, "x");
    Conn b = a;
    b.pid = 0;
    CHECK(keyOf(a) == keyOf(b));
    CHECK(ConnKeyHash()(keyOf(a)) == ConnKeyHash()(keyOf(b)));
    Conn u1 = mk(Proto::UDP, "0.0.0.0", 5353, "0.0.0.0", 0, "", 10, "a");
    Conn u2 = u1;
    u2.pid = 11;
    CHECK(!(keyOf(u1) == keyOf(u2)));
    CHECK(!u1.hasRemote());
    CHECK(a.hasRemote());
}

// ------------------------------------------------------------------ sha256

static void testSha256() {
    std::cout << "sha256\n";
    // Vectores oficiales FIPS 180-4 (implementación portable: la de Linux/macOS).
    CHECK_EQ(sha256Hex("", 0), std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    CHECK_EQ(sha256Hex("abc", 3), std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    const char* m56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    CHECK_EQ(sha256Hex(m56, std::strlen(m56)),
             std::string("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    const std::string million(1000000, 'a');
    CHECK_EQ(sha256Hex(million.data(), million.size()),
             std::string("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));

    // sha256File (BCrypt en Windows) debe coincidir con la portable.
    const auto path = std::filesystem::temp_directory_path() / "netanalyzer_test_sha.bin";
    { std::ofstream(path, std::ios::binary) << million; }
    CHECK_EQ(sha256File(path.u8string()), sha256Hex(million.data(), million.size()));
    std::filesystem::remove(path);
    CHECK_EQ(sha256File("/no/existe/netanalyzer.exe"), std::string(""));
}

// ------------------------------------------------------------------ tracker

static const ConnEvent* lastEvent(const Tracker& t) { return t.events.empty() ? nullptr : &t.events.back(); }

static void testTracker() {
    std::cout << "tracker\n";
    Tracker t;
    std::vector<Conn> s1 = {mk(Proto::TCP, "10.0.0.2", 50000, "1.1.1.1", 443, "ESTABLISHED", 100, "app.exe"),
                            mk(Proto::TCP, "0.0.0.0", 80, "0.0.0.0", 0, "LISTEN", 200, "server.exe")};
    // 1) Lo que ya existía al arrancar no genera eventos.
    CHECK_EQ(t.update(s1, 1000.0), 0);
    CHECK_EQ(t.live.size(), size_t(2));
    CHECK_EQ(t.totalOpens, uint64_t(2));
    CHECK(t.live.begin()->second.baseline);
    CHECK_EQ(t.hosts.size(), size_t(1));  // solo la que tiene destino remoto
    CHECK_EQ(t.procs[200].listening, 1);

    // 2) Conexión nueva al mismo host: evento de apertura, resaltada como nueva.
    auto s2 = s1;
    s2.push_back(mk(Proto::TCP, "10.0.0.2", 50001, "1.1.1.1", 443, "ESTABLISHED", 100, "app.exe"));
    CHECK_EQ(t.update(s2, 1001.0), 1);
    const ConnEvent* ev = lastEvent(t);
    CHECK(ev && ev->open);
    CHECK(ev && ev->interval < 0);  // primera apertura observada hacia ese host
    const HostStats& h = t.hosts.at(ip("1.1.1.1"));
    CHECK_EQ(h.total, 2);
    CHECK_EQ(h.active, 2);
    CHECK(t.live.at(keyOf(s2[2])).st == LiveConn::St::New);

    // 3) Otra apertura 3 s después: intervalo de 3 s.
    auto s3 = s2;
    s3.push_back(mk(Proto::TCP, "10.0.0.2", 50002, "1.1.1.1", 443, "ESTABLISHED", 100, "app.exe"));
    CHECK_EQ(t.update(s3, 1004.0), 1);
    CHECK(lastEvent(t)->interval > 2.99 && lastEvent(t)->interval < 3.01);
    CHECK(h.avgInterval() > 2.99 && h.avgInterval() < 3.01);
    CHECK(t.live.at(keyOf(s2[2])).st == LiveConn::St::Active);  // pasó el tiempo de resaltado

    // 4) Dos aperturas en el mismo muestreo: la segunda es "simultánea", sin intervalo de 0.
    auto s4 = s3;
    s4.push_back(mk(Proto::TCP, "10.0.0.2", 50003, "1.1.1.1", 443, "ESTABLISHED", 100, "app.exe"));
    s4.push_back(mk(Proto::TCP, "10.0.0.2", 50004, "1.1.1.1", 443, "ESTABLISHED", 100, "app.exe"));
    CHECK_EQ(t.update(s4, 1006.0), 2);
    CHECK(lastEvent(t)->burst);
    CHECK_EQ(h.intervals.size(), size_t(2));  // 3 s y 2 s; la simultánea no añade intervalo
    CHECK(h.minInterval > 1.99 && h.minInterval < 2.01);
    CHECK_EQ(h.ratePerMin(1006.0), 4);

    // 5) Windows pasa la conexión a TIME_WAIT con PID 0: no es cierre+apertura y conserva el dueño.
    auto s5 = s4;
    s5[2].status = "TIME_WAIT";
    s5[2].pid = 0;
    s5[2].pname = "System Idle";
    CHECK_EQ(t.update(s5, 1007.0), 0);
    CHECK_EQ(t.live.at(keyOf(s5[2])).c.pid, 100);
    CHECK_EQ(std::string(t.live.at(keyOf(s5[2])).c.status), std::string("TIME_WAIT"));
    CHECK(h.procs.count("System Idle") == 0);

    // 6) Desaparece: evento de cierre con su duración, visible en rojo y luego eliminada.
    auto s6 = s5;
    s6.erase(s6.begin() + 2);
    CHECK_EQ(t.update(s6, 1008.0), 1);
    CHECK(!lastEvent(t)->open);
    CHECK(lastEvent(t)->duration > 6.99 && lastEvent(t)->duration < 7.01);
    CHECK(t.live.at(keyOf(s5[2])).st == LiveConn::St::Closed);
    CHECK_EQ(t.hosts.at(ip("1.1.1.1")).active, 4);
    t.update(s6, 1008.0 + t.linger + 0.1);
    CHECK(t.live.count(keyOf(s5[2])) == 0);

    // 7) Reaparece la misma 4-tupla tras cerrarse: cuenta como conexión nueva.
    CHECK_EQ(t.update(s5, 1020.0), 1);
    CHECK(lastEvent(t)->open);

    // 8) Duplicados en la misma instantánea no cuentan dos veces.
    Tracker d;
    std::vector<Conn> dup = {s1[0], s1[0]};
    d.update(dup, 1.0);
    CHECK_EQ(d.live.size(), size_t(1));
    CHECK_EQ(d.totalOpens, uint64_t(1));

    // 9) Reinicio.
    t.reset();
    CHECK(t.live.empty() && t.hosts.empty() && t.events.empty() && t.totalOpens == 0);
}

// ------------------------------------------------------------------ límites y series del tracker

static void testTrackerLimits() {
    std::cout << "tracker: límites y series\n";
    // La ventana de 1 hora se conserva entera también con muestreo rápido (0,25 s).
    Tracker t;
    std::vector<Conn> none;
    for (int i = 0; i <= 4 * 4000; ++i) t.update(none, 10000.0 + i * 0.25);
    const double end = 10000.0 + 4000;
    CHECK(t.timeline.front().ts <= end - 3600 && t.timeline.front().ts > end - 3602);

    // Los hosts inactivos más antiguos se olvidan; los activos, nunca.
    Tracker h;
    std::vector<Conn> keep = {mk(Proto::TCP, "10.0.0.2", 1, "1.1.1.1", 443, "ESTABLISHED", 7, "app")};
    h.update(keep, 1.0);
    for (int i = 0; i < 60; ++i) {
        std::vector<Conn> s = keep;
        for (int j = 0; j < 100; ++j) {
            const std::string r = "20.0." + std::to_string(i) + "." + std::to_string(j);
            s.push_back(mk(Proto::TCP, "10.0.0.2", uint16_t(1000 + j), r.c_str(), 443, "ESTABLISHED", 7, "app"));
        }
        h.update(s, 2.0 + i);
    }
    CHECK(h.hosts.size() <= Tracker::kMaxHosts);
    CHECK(h.hosts.count(ip("1.1.1.1")) == 1);
    CHECK(h.hosts.count(ip("20.0.0.0")) == 0);
    CHECK(h.hosts.count(ip("20.0.59.99")) == 1);
    CHECK_EQ(h.activeTcp, 101);
    CHECK_EQ(h.activeHosts, 101);
    CHECK_EQ(h.activeProcs, 1);

    // buildSeries: agrupa sin perder los picos y respeta la ventana.
    std::deque<Sample> tl;
    for (int i = 0; i < 10000; ++i) tl.push_back({double(i), 0, 0, i == 9500 ? 50.0 : 1.0, 0, 10, 3});
    const Series all = buildSeries(tl, 0, 9999, 500);
    CHECK(all.ts.size() >= 499 && all.ts.size() <= 502);
    CHECK_EQ(all.maxRate, 50.0);
    CHECK_EQ(*std::max_element(all.rateTcp.begin(), all.rateTcp.end()), 50.0);
    CHECK_EQ(all.ts.back(), 9999.0);
    const Series tail = buildSeries(tl, 9900, 9999, 500);
    CHECK_EQ(tail.ts.size(), size_t(101));  // 100 de la ventana + la anterior
    CHECK_EQ(tail.maxRate, 1.0);
    CHECK_EQ(tail.maxActive, 10.0);
    CHECK(buildSeries({}, 0, 1, 10).ts.empty());

    // Los sockets sin texto de IP (así llegan del recolector) se completan al registrarse.
    Tracker f;
    std::vector<Conn> raw = {keep[0]};
    raw[0].lstr.clear();
    raw[0].rstr.clear();
    f.update(raw, 1.0);
    CHECK_EQ(f.live.begin()->second.c.rstr, std::string("1.1.1.1"));
    CHECK_EQ(f.hosts.begin()->second.ipStr, std::string("1.1.1.1"));
}

// ------------------------------------------------------------------ filtro

static void testFilter() {
    std::cout << "filtro\n";
    FilterRow r;
    r.add(Field::Proto, "TCP");
    r.add(Field::Proc, "Chrome.exe");
    r.add(Field::Pid, "4430");
    r.add(Field::Ip, "1.2.3.4");
    r.add(Field::Port, "443");
    r.add(Field::Any, "1.2.3.4:443");
    r.add(Field::State, "ESTABLISHED");
    r.add(Field::Path, "C:\\Program Files\\Chrome.exe");
    auto m = [&r](const char* q) {
        Filter f;
        f.parse(q);
        return f.match(r);
    };
    CHECK(m(""));
    CHECK(m("chrome 443"));
    CHECK(!m("firefox"));
    CHECK(!m("-chrome"));
    CHECK(m("-firefox CHROME"));
    CHECK(m("1.2.3.4:443"));  // no es un campo: texto libre
    CHECK(!m("::1"));
    CHECK(m("puerto:443") && m("port:443"));
    CHECK(!m("puerto:44"));  // exacto
    CHECK(!m("pid:443") && m("pid:4430"));
    CHECK(m("proc:chrome estado:estab -estado:time_wait"));
    CHECK(!m("-proc:chrome"));
    CHECK(!m("host:chrome"));  // la fila no tiene ese campo
    CHECK(m("puerto:") && m("-") == false);  // campo a medio escribir no filtra; "-" suelto es texto
    CHECK(m("\"program files\"") && !m("\"program chrome\""));
    CHECK(m("ruta:\"program files\""));
    CHECK(m("-\"otra cosa\""));
    CHECK(!m("tcp\"chrome\""));  // no casa a caballo entre campos
    CHECK(m("ip:=1.2.3.4") && !m("ip:=1.2.3") && m("ip:1.2.3"));  // "=" exige el valor exacto
    CHECK(m("proc:=chrome.exe") && !m("proc:=chrome"));
    CHECK(m("ip:="));  // a medio escribir
    r.add(Field::Signer, "sin firmar");
    r.add(Field::Parent, "explorer.exe");
    CHECK(m("firma:\"sin firmar\" padre:explorer") && !m("-firma:sin"));
    r.add(Field::Tree, "4430");
    r.add(Field::Tree, "120");
    CHECK(m("arbol:120") && m("árbol:4430") && !m("arbol:12") && !m("pid:120"));
    Filter f;
    f.parse("-org:microsoft proc:x");
    CHECK(f.excludes(Field::Org) && !f.excludes(Field::Proc));
    f.parse("-microsoft");
    CHECK(f.excludes(Field::Org));  // la exclusión libre mira todas las columnas
}

static void testRules() {
    std::cout << "reglas\n";
    Rule r;
    r.name = " PowerShell\t";
    r.text = "proc:powershell -org:\"microsoft corp\"";
    CHECK(r.prepare());
    CHECK_EQ(r.name, std::string("PowerShell"));
    r.action = Rule::Action::Mute;
    r.enabled = false;
    Rule back;
    CHECK(Rule::parse(r.serialize() + "\r", back));
    CHECK_EQ(back.name, r.name);
    CHECK_EQ(back.text, r.text);
    CHECK(back.action == Rule::Action::Mute && !back.enabled && !back.filter.empty());
    // Un filtro que casaría con todo no es válido como regla.
    r.text = "  ";
    CHECK(!r.prepare());
    r.text = "puerto:";
    CHECK(!r.prepare());
    CHECK(!Rule::parse("", back) && !Rule::parse("1|1|sin filtro\t", back) && !Rule::parse("9|1|a\tb", back));
    r.name.clear();
    r.text = "puerto:22";
    CHECK(r.prepare() && r.name == r.text);
}

static void testBeacon() {
    std::cout << "conexiones periódicas\n";
    unsigned seed = 12345;
    auto rnd = [&seed] { return double((seed = seed * 1103515245u + 12345u) >> 16 & 0x7fff) / 32768.0; };
    auto series = [](int n, auto gap) {
        std::deque<double> v;
        double t = 1000;
        for (int i = 0; i < n; ++i) v.push_back(t += gap(i));
        return v;
    };
    const Beacon exact = detectBeacon(series(10, [](int) { return 60.0; }), 0, 5);
    CHECK(exact.periodic() && exact.score == 100 && exact.period == 60.0);
    CHECK(detectBeacon(series(7, [](int) { return 60.0; }), 0, 5).score == 100);  // 6 intervalos
    CHECK_EQ(detectBeacon(series(6, [](int) { return 60.0; }), 0, 5).score, -1);  // faltan datos
    CHECK(detectBeacon(series(40, [&](int) { return 60 * (0.8 + 0.4 * rnd()); }), 0, 5).periodic());  // ±20 %
    CHECK(detectBeacon(series(20, [](int i) { return i == 9 ? 3600.0 : 60.0; }), 0, 5).periodic());   // una pausa
    // Tres conexiones en paralelo por contacto cuentan como una.
    const Beacon triple = detectBeacon(series(36, [](int i) { return i % 3 ? 0.5 : 59.0; }), 0, 5);
    CHECK(triple.periodic() && triple.period > 59.9 && triple.period < 60.1);
    // Tráfico aleatorio (llegadas de Poisson): prácticamente nunca debe parecer regular.
    int falsePositives = 0;
    for (int k = 0; k < 500; ++k)
        falsePositives += detectBeacon(series(40, [&](int) { return -30 * std::log(1 - rnd()); }), 0, 5).periodic();
    CHECK(falsePositives <= 2);
    // La mitad regular y la otra mitad no: no es periódico.
    CHECK(!detectBeacon(series(40, [&](int i) { return i % 2 ? 60.0 : 200 * rnd() + 100; }), 0, 5).periodic());
    // Tráfico continuo visto con muestreo de 10 s: parece "cada 10 s" y no debe informarse.
    CHECK_EQ(detectBeacon(series(40, [](int) { return 10.0; }), 0, 50).score, -1);
    CHECK_EQ(detectBeacon(series(40, [](int) { return 60.0; }), 1e6, 5).score, -1);  // todo anterior a `from`

    // A través del tracker: una conexión corta cada 30 s, con muestreo de 1 s.
    Tracker t;
    std::vector<Conn> none;
    double now = 1000;
    t.update(none, now);
    for (int i = 0; i < 8; ++i) {
        std::vector<Conn> one = {mk(Proto::TCP, "10.0.0.2", uint16_t(50000 + i), "1.1.1.1", 443, "ESTABLISHED", 7, "x")};
        t.update(one, now += 1);
        t.update(none, now += 29);
    }
    CHECK(t.hosts.at(ip("1.1.1.1")).beacon.periodic());
    CHECK_EQ(int(t.hosts.at(ip("1.1.1.1")).beacon.period), 30);
}

static void testHistory() {
    std::cout << "historial\n";
    CHECK_EQ(fmtBytes(0), std::string("0 B"));
    CHECK_EQ(fmtBytes(1536), std::string("1.5 KB"));
    CHECK_EQ(fmtBytes(1023.9), std::string("1.0 KB"));
    CHECK_EQ(fmtBytes(250.0 * 1024 * 1024), std::string("250 MB"));

    // Carpeta con tildes: las rutas van en UTF-8.
    const auto dir = std::filesystem::temp_directory_path() / std::filesystem::u8path("netanalyzer_prueba_ñ");
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir);
    const std::string path = (dir / "h.db").u8string();
    const double day = 86400, t0 = 1.8e9;  // múltiplo exacto de una hora
    auto row = [](const char* proc, const char* rip, const char* country, double t) {
        HistoryRow r;
        r.proc = proc;
        r.ip = rip;
        r.country = country;
        r.port = 443;
        r.first = r.last = t;
        r.count = 1;
        r.in = 100;
        return r;
    };
    {
        HistoryDb db;
        CHECK(db.open(path));
        std::vector<HistoryRow> fresh;
        CHECK(db.write({row("a.exe", "1.1.1.1", "", t0)}, &fresh));
        HistoryRow later = row("a.exe", "1.1.1.1", "US", t0 + 60);  // el país llega después
        later.host = "uno";
        CHECK(db.write({later, row("a.exe", "1.1.1.1", "", t0 + 7200)}, &fresh));
        std::vector<HistoryRow> out;
        CHECK(db.query(0, 100, out));
        CHECK_EQ(out.size(), size_t(1));  // varias horas, un destino
        CHECK(out[0].count == 3 && out[0].in == 300 && out[0].host == "uno" && out[0].country == "US");
        CHECK(out[0].first == t0 && out[0].last == t0 + 7200);
        CHECK(fresh.empty());

        // País nuevo: solo si el programa ya lleva un día, y una vez.
        CHECK(db.write({row("a.exe", "2.2.2.2", "DE", t0 + 3600)}, &fresh));
        CHECK(fresh.empty());  // aún aprendiendo
        CHECK(db.write({row("a.exe", "3.3.3.3", "US", t0 + 2 * day), row("b.exe", "3.3.3.3", "FR", t0 + 2 * day)}, &fresh));
        CHECK(fresh.empty());  // país conocido; programa recién visto
        CHECK(db.write({row("a.exe", "4.4.4.4", "FR", t0 + 2 * day), row("a.exe", "4.4.4.5", "FR", t0 + 2 * day)}, &fresh));
        CHECK(fresh.size() == 1 && fresh[0].ip == "4.4.4.4");
        fresh.clear();
        CHECK(db.write({row("a.exe", "4.4.4.4", "FR", t0 + 2 * day + 10)}, &fresh));
        CHECK(fresh.empty());

        out.clear();
        CHECK(db.query(t0 + day, 2, out) && out.size() == 2);  // límite
        CHECK(db.purge(t0 + day));
        out.clear();
        CHECK(db.query(0, 100, out));
        CHECK_EQ(out.size(), size_t(4));
        CHECK(db.write({row("'; DROP TABLE visits;--", "5.5.5.5", "", t0 + 2 * day)}, nullptr));
        CHECK(db.clear());
        out.clear();
        CHECK(db.query(0, 100, out) && out.empty());
    }
    {
        std::ofstream((dir / "roto.db"), std::ios::binary) << std::string(4096, 'x');
        HistoryDb bad;
        CHECK(!bad.open((dir / "roto.db").u8string()) && !bad.error().empty());
        CHECK(!bad.write({row("a", "1.1.1.1", "", t0)}, nullptr));
    }
    // Con hilo: lo pendiente se escribe al cerrar; sin activar no se crea ningún archivo.
    const std::string path2 = (dir / "h2.db").u8string();
    { History h(path2); h.add({row("a", "1.1.1.1", "", nowSeconds())}); }
    CHECK(!std::filesystem::exists(dir / "h2.db"));
    {
        History h(path2);
        h.configure(true, 30);
        h.add({row("a", "1.1.1.1", "", nowSeconds()), row("viejo", "1.1.1.1", "", nowSeconds() - 40 * day)});
    }
    {
        History h(path2);
        h.query(0);
        std::vector<HistoryRow> out;
        bool cut = true, got = false;
        for (int i = 0; i < 200 && !(got = h.takeResult(out, cut)); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        CHECK(got && !cut && out.size() == 1 && out[0].proc == "a");  // lo de hace 40 días caducó
    }
    std::filesystem::remove_all(dir, ec);
    CHECK(!ec);  // sin archivos abiertos
}

static void testTraffic() {
    std::cout << "tráfico\n";
    // Evento TCPv4 enviado: PID 7, 1500 bytes, destino 1.2.3.4:443, origen 10.0.0.2:50000.
    const uint8_t v4[] = {7, 0, 0, 0, 0xDC, 5, 0, 0, 1, 2, 3, 4, 10, 0, 0, 2, 1, 0xBB, 0xC3, 0x50, 9, 9, 9, 9};
    TrafficDelta d;
    CHECK(parseTrafficEvent(10, v4, sizeof v4, d));
    CHECK(d.proto == Proto::TCP && d.pid == 7 && d.out == 1500 && d.in == 0);
    CHECK(d.a == ip("10.0.0.2") && d.aport == 50000 && d.b == ip("1.2.3.4") && d.bport == 443);
    CHECK(parseTrafficEvent(43, v4, sizeof v4, d) && d.proto == Proto::UDP && d.in == 1500 && d.out == 0);
    CHECK(!parseTrafficEvent(12, v4, sizeof v4, d));  // conexión, no datos
    CHECK(!parseTrafficEvent(10, v4, 19, d) && !parseTrafficEvent(27, v4, sizeof v4, d));  // incompletos
    std::vector<uint8_t> v6(8 + 32 + 4);
    v6[0] = 7;
    v6[4] = 100;
    v6[8 + 15] = 1;
    v6[24 + 15] = 2;
    v6[41] = 80;
    v6[43] = 90;
    CHECK(parseTrafficEvent(27, v6.data(), v6.size(), d));
    CHECK(d.b == ip("::1") && d.a == ip("::2") && d.bport == 80 && d.aport == 90 && d.in == 100);

    TrafficMonitor m;
    TrafficDelta x{Proto::TCP, 7, ip("10.0.0.2"), ip("1.2.3.4"), 50000, 443, 0, 100};
    m.add(x);
    m.add(x);
    const auto sum = m.take();
    CHECK(sum.size() == 1 && sum[0].out == 200 && m.take().empty());

    Tracker t;
    std::vector<Conn> c = {mk(Proto::TCP, "10.0.0.2", 50000, "1.2.3.4", 443, "ESTABLISHED", 7, "a"),
                           mk(Proto::TCP, "127.0.0.1", 1000, "127.0.0.1", 2000, "ESTABLISHED", 8, "cliente"),
                           mk(Proto::TCP, "127.0.0.1", 2000, "127.0.0.1", 1000, "ESTABLISHED", 9, "servidor"),
                           mk(Proto::UDP, "0.0.0.0", 5353, "0.0.0.0", 0, "", 7, "a")};
    t.update(c, 100);
    t.applyTraffic({}, 100);
    t.update(c, 102);
    t.applyTraffic({{Proto::TCP, 7, ip("10.0.0.2"), ip("1.2.3.4"), 50000, 443, 0, 1000},   // origen = local
                    {Proto::TCP, 7, ip("1.2.3.4"), ip("10.0.0.2"), 443, 50000, 5000, 0},   // origen = remoto
                    {Proto::TCP, 9, ip("127.0.0.1"), ip("127.0.0.1"), 1000, 2000, 50, 0},  // localhost: decide el PID
                    {Proto::UDP, 7, ip("8.8.8.8"), ip("10.0.0.2"), 53, 5353, 70, 0}},
                   102);
    const Bytes& conn = t.live.at(keyOf(c[0])).bytes;
    CHECK(conn.in == 5000 && conn.out == 1000);
    CHECK(conn.rateIn > 1000 && conn.rateIn < 2500);  // 2500 B/s, suavizado
    CHECK(t.live.at(keyOf(c[1])).bytes.total() == 0 && t.live.at(keyOf(c[2])).bytes.in == 50);
    CHECK_EQ(t.live.at(keyOf(c[3])).bytes.in, uint64_t(70));
    CHECK(t.hosts.at(ip("1.2.3.4")).bytes.total() == 6000);
    CHECK(t.procs[7].bytes.in == 5070 && t.procs[8].bytes.total() == 0);
    CHECK(t.bytes.in == 5070 && t.bytes.out == 1000);  // sin localhost
    for (int i = 1; i < 20; ++i) t.applyTraffic({}, 102 + i * 2);
    CHECK(conn.rateIn == 0 && conn.in == 5000);

#ifdef _WIN32
    // Con administrador se mide tráfico real; sin él tiene que fallar explicando por qué.
    std::string err;
    if (!isElevated()) {
        CHECK(!m.start(err) && !m.running() && !err.empty());
        return;
    }
    const bool started = m.start(err);
    if (!started) std::cout << "  (no medido: " << err << ")\n";
    if (!started) return;
    SOCKET srv = socket(AF_INET, SOCK_STREAM, 0), cli = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof addr;
    bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
    listen(srv, 1);
    getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &len);
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    CHECK(connect(cli, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0);
    SOCKET peer = accept(srv, nullptr, nullptr);
    const std::vector<char> data(20000, 'x');
    send(cli, data.data(), int(data.size()), 0);
    std::vector<char> got(data.size());
    recv(peer, got.data(), int(got.size()), MSG_WAITALL);
    uint64_t in = 0, out = 0;
    for (int i = 0; i < 50 && (in < data.size() || out < data.size()); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        for (const TrafficDelta& e : m.take()) {
            if (e.pid != int(GetCurrentProcessId())) continue;
            in += e.in;
            out += e.out;
        }
    }
    std::cout << "  medido: enviado " << out << ", recibido " << in << " (reales: " << data.size() << ")\n";
    CHECK(in == data.size() && out == data.size());
    closesocket(cli);
    closesocket(peer);
    closesocket(srv);
    m.stop();
    CHECK(!m.running());
#endif
}

// Solo consulta el cortafuegos: los tests nunca añaden ni quitan reglas.
static void testNetControl() {
    std::cout << "cerrar y bloquear\n";
    IpAddr a;
    CHECK(parseIp("1.2.3.4", a) && a == ip("1.2.3.4"));
    CHECK(parseIp("2001:db8::1", a) && a.family == 6);
    CHECK(!parseIp("1.2.3", a) && !parseIp("", a) && !parseIp("1.2.3.0/24", a));

    // Lo que dejaría una regla demasiado amplia o el equipo sin red no se puede bloquear.
    CHECK(blockRefusal({false, "8.8.8.8"}).empty() && blockRefusal({false, "2606:4700::1111"}).empty());
    for (const char* bad : {"", "*", "any", "LocalSubnet", "1.2.3.0/24", "1.1.1.1,2.2.2.2", "0.0.0.0", "::", "127.0.0.1",
                            "::1", "224.0.0.251", "255.255.255.255", "fe80::1"})
        CHECK(!blockRefusal({false, bad}).empty());
    CHECK(blockRefusal({true, "C:\\Program Files\\x\\x.exe"}).empty());
    CHECK(!blockRefusal({true, ""}).empty() && !blockRefusal({true, "x.exe"}).empty());
    CHECK(!blockRefusal({true, "C:\\Windows\\System32\\SvcHost.exe"}).empty());
    CHECK(blockWarning({false, "8.8.8.8"}).empty() && !blockWarning({false, "192.168.1.1"}).empty());
    CHECK(blockWarning({true, "C:\\x\\x.exe"}).empty() && !blockWarning({true, "C:\\Windows\\explorer.exe"}).empty());
    CHECK(blockRuleName({false, "1.2.3.4"}, true) != blockRuleName({false, "1.2.3.4"}, false));

    std::string err;
#ifdef _WIN32
    CHECK(canCloseConnection(mk(Proto::TCP, "10.0.0.2", 5, "1.2.3.4", 443, "ESTABLISHED", 7, "a")));
    CHECK(!canCloseConnection(mk(Proto::TCP, "::2", 5, "2001:db8::1", 443, "ESTABLISHED", 7, "a")));
    CHECK(!canCloseConnection(mk(Proto::UDP, "10.0.0.2", 5, "1.2.3.4", 443, "", 7, "a")));
    CHECK(!canCloseConnection(mk(Proto::TCP, "0.0.0.0", 80, "0.0.0.0", 0, "LISTEN", 7, "a")));
    std::vector<Block> blocks;
    bool on = true;
    CHECK(listBlocks(blocks, on, err) && err.empty());
#else
    CHECK(!netControlSupported() && !addBlock({false, "8.8.8.8"}, err) && !err.empty());
#endif
}

static void testProcInfo() {
    std::cout << "datos de procesos\n";
    const std::unordered_map<int, ProcEntry> fake = {
        {10, {0, "padre", 100}}, {20, {10, "hijo", 200}}, {30, {40, "huerfano", 200}}, {40, {0, "reutilizado", 300}}};
    const std::unordered_map<int, std::vector<ServiceEntry>> svc = {{20, {{"A", "Uno"}, {"B", "Dos"}, {"C", "Tres"}}}};
    const ProcDetails d = describeProcess(20, fake, svc);
    CHECK(d.ready && d.ppid == 10);
    CHECK_EQ(d.parentLabel(), std::string("padre"));
    CHECK_EQ(d.servicesLabel(), std::string("A, B +1"));
    CHECK(d.ancestors == std::vector<int>{10});
    CHECK(describeProcess(30, fake, svc).ancestors.empty());
    CHECK_EQ(describeProcess(30, fake, svc).parentLabel(), std::string("(terminado)"));  // PID reutilizado
    CHECK(describeProcess(99, fake, svc).ready);

#ifdef _WIN32
    const int me = int(GetCurrentProcessId());
#else
    const int me = int(getpid());
#endif
    std::unordered_map<int, ProcEntry> procs;
    CHECK(listProcesses(procs));
    CHECK(procs.count(me) && procs[me].ppid > 0);
    CHECK(procs[me].name.find("netanalyzer_tes") != std::string::npos);  // Linux recorta a 15 caracteres
#ifdef _WIN32
    std::unordered_map<int, std::vector<ServiceEntry>> services;
    listServices(services);
    bool hosted = false;
    for (const auto& [pid, list] : services) hosted |= procs.count(pid) && procs[pid].name == "svchost.exe";
    CHECK(hosted);
    CHECK(verifySignature(processPath(me)).st == Signature::St::Unsigned);  // los tests no se firman
    char sys[MAX_PATH];
    GetSystemDirectoryA(sys, MAX_PATH);
    const Signature win = verifySignature(std::string(sys) + "\\svchost.exe");
    CHECK(win.st == Signature::St::Signed);
    CHECK(win.publisher.find("Microsoft") != std::string::npos);
    CHECK(verifySignature("C:\\no\\existe.exe").st == Signature::St::NoAccess);
#endif
}

static void testFileAndQueue() {
    std::cout << "archivos y cola de muestreos\n";
    const auto path = std::filesystem::temp_directory_path() / "netanalyzer_test_atomic.txt";
    CHECK(writeFileAtomic(path.u8string(), "uno"));
    CHECK(writeFileAtomic(path.u8string(), "dos"));  // reemplaza
    std::string got;
    { std::ifstream(path) >> got; }
    CHECK_EQ(got, std::string("dos"));
    CHECK(!std::filesystem::exists(path.u8string() + ".tmp"));
    std::filesystem::remove(path);
    CHECK(!writeFileAtomic((path / "no" / "existe").u8string(), "x"));

    // Si la interfaz tarda en recogerlos, los muestreos se conservan todos y en orden.
    CollectorThread col({});
    col.setInterval(0.1);
    std::this_thread::sleep_for(std::chrono::milliseconds(700));
    col.setPaused(true);
    Snapshot s;
    int n = 0;
    double prev = 0;
    while (col.take(s)) {
        CHECK(s.ts >= prev && !s.conns.empty());
        prev = s.ts;
        ++n;
    }
    CHECK(n >= 3);
}

// ------------------------------------------------------------------ veredictos

static void testVerdicts() {
    std::cout << "veredictos\n";
    VtResult v;
    CHECK_EQ(v.label(), std::string(""));
    CHECK_EQ(v.severity(), -1);
    v.st = VtResult::St::Done;
    v.harmless = 60;
    v.undetected = 10;
    CHECK_EQ(v.label(), std::string("0/70"));
    CHECK_EQ(std::string(v.verdict()), std::string("limpio"));
    v.malicious = 1;
    CHECK_EQ(v.severity(), 1);
    v.malicious = 3;
    CHECK_EQ(v.severity(), 2);
    CHECK_EQ(v.label(), std::string("3/73"));
    VtResult nf;
    nf.st = VtResult::St::NotFound;
    CHECK_EQ(nf.label(), std::string("desconocido"));
    CHECK(v.sortKey() > nf.sortKey());

    RepResult r;
    CHECK_EQ(r.label(), std::string(""));
    r.active = true;
    CHECK_EQ(r.label(), std::string("cargando"));
    r.listsReady = true;
    r.severity = 0;
    CHECK_EQ(r.label(), std::string("sin reportes"));
    r.severity = 1;
    r.tor = true;
    r.lists = "Tor";
    CHECK_EQ(r.label(), std::string("Tor"));
    r.lists = "Tor, CINS Army (atacantes)";
    CHECK_EQ(r.label(), std::string("sospechoso"));
    r.severity = 2;
    CHECK_EQ(r.label(), std::string("malicioso"));
}

// ------------------------------------------------------------------ listas negras

struct ReputationTest {
    static void run() {
        std::cout << "listas negras\n";
        Reputation::List l;
        Reputation::parseInto(l, "# comentario\n"
                                 "; otro comentario\n"
                                 "1.2.3.4\n"
                                 "  5.6.7.8   # con comentario al final\n"
                                 "10.20.0.0/16\n"
                                 "10.20.128.0/17\n"  // solapada: se fusiona
                                 "9.9.9.9;SBL123\n"
                                 "{\"cidr\":\"203.0.113.0/24\",\"sblid\":\"SBL1\",\"rir\":\"apnic\"}\n"
                                 "{\"type\":\"metadata\",\"timestamp\":1}\n"
                                 "2001:db8:abcd::/48\n"
                                 "2001:db8:1::5\n"
                                 "esto-no-es-una-ip\n"
                                 "300.1.1.1\n"
                                 "\r\n");
        Reputation::finalize(l);
        CHECK_EQ(l.raw.size(), size_t(8));  // metadatos, texto e IPs inválidas se descartan
        CHECK_EQ(l.v4.size(), size_t(5));  // las dos /16 y /17 solapadas quedan en una
        CHECK(Reputation::contains(l, ip("1.2.3.4")));
        CHECK(!Reputation::contains(l, ip("1.2.3.5")));
        CHECK(Reputation::contains(l, ip("5.6.7.8")));
        CHECK(Reputation::contains(l, ip("9.9.9.9")));
        CHECK(Reputation::contains(l, ip("10.20.255.255")));
        CHECK(!Reputation::contains(l, ip("10.21.0.0")));
        CHECK(Reputation::contains(l, ip("203.0.113.77")));
        CHECK(!Reputation::contains(l, ip("203.0.114.1")));
        CHECK(Reputation::contains(l, ip("::ffff:1.2.3.4")));  // IPv4 mapeada en IPv6
        CHECK(Reputation::contains(l, ip("2001:db8:abcd:1234::1")));
        CHECK(!Reputation::contains(l, ip("2001:db8:abce::1")));
        CHECK(Reputation::contains(l, ip("2001:db8:1::5")));
        CHECK(!Reputation::contains(l, ip("2001:db8:1::6")));

        // Prefijos que no son múltiplo de 8 y extremos.
        Reputation::List e;
        Reputation::parseInto(e, "0.0.0.0/0\n2001:db8:8000::/33\n");
        Reputation::finalize(e);
        CHECK(Reputation::contains(e, ip("255.255.255.255")));
        CHECK(Reputation::contains(e, ip("2001:db8:ffff::1")));
        CHECK(!Reputation::contains(e, ip("2001:db8:7fff::1")));
        Reputation::List empty;
        CHECK(!Reputation::contains(empty, ip("1.1.1.1")));
    }
};

// ------------------------------------------------------------------ recolector (API real del SO)

static void testCollector() {
    std::cout << "recolector\n";
#ifdef _WIN32
    using sock_t = SOCKET;
    const sock_t bad = INVALID_SOCKET;
    const int myPid = int(GetCurrentProcessId());
#else
    using sock_t = int;
    const sock_t bad = -1;
    const int myPid = int(getpid());
#endif
    // Abre un socket en escucha propio y comprueba que el recolector lo ve con nuestro PID.
    sock_t s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(s != bad);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0);
    CHECK(listen(s, 1) == 0);
    socklen_t len = sizeof addr;
    getsockname(s, reinterpret_cast<sockaddr*>(&addr), &len);
    const uint16_t port = ntohs(addr.sin_port);

    auto col = Collector::create();
    std::vector<Conn> conns;
    std::string err;
    CHECK(col->collect(conns, err));
    CHECK(err.empty());
    CHECK(conns.size() > 0);
    bool found = false;
    for (Conn& c : conns) {
        c.finalize();
        if (c.proto == Proto::TCP && c.lport == port && c.lstr == "127.0.0.1") {
            found = true;
            CHECK_EQ(c.pid, myPid);
            CHECK_EQ(std::string(c.status), std::string("LISTEN"));
            CHECK(!c.pname.empty());
        }
    }
    CHECK(found);
    const std::string path = processPath(myPid);
    CHECK(!path.empty());
    CHECK(path.find("netanalyzer_tests") != std::string::npos);
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
}

// ------------------------------------------------------------------ contenido de las conexiones

static void testCrypto() {
    std::cout << "Cifrado\n";
    CHECK_EQ(toHex(hashOf(HashAlg::Sha1, "abc")), std::string("a9993e364706816aba3e25717850c26c9cd0d89d"));
    CHECK_EQ(toHex(hashOf(HashAlg::Sha256, "abc")), std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK_EQ(toHex(hashOf(HashAlg::Sha384, "abc")),
             std::string("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"));
    for (size_t n : {55, 56, 63, 64, 65, 111, 112, 119, 128})  // alrededor del límite de bloque
        CHECK_EQ(toHex(hashOf(HashAlg::Sha256, std::string(n, 'a'))), sha256Hex(std::string(n, 'a').data(), n));
    CHECK_EQ(toHex(hmacOf(HashAlg::Sha256, "Jefe", "what do ya want for nothing?")),  // RFC 4231
             std::string("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    // AES-GCM, caso 4 de la especificación.
    const std::string key = fromHex("feffe9928665731c6d6a8f9467308308"), iv = fromHex("cafebabefacedbaddecaf888");
    const std::string aad = fromHex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    std::string sealed = fromHex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa05"
                                 "1ba30b396a0aac973d58e0915bc94fbc3221a5db94fae95ae7121a47");
    std::string out;
    CHECK(aesGcmOpen(key, iv, aad, sealed, out));
    CHECK_EQ(toHex(out), std::string("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525"
                                     "b16aedf5aa0de657ba637b39"));
    sealed[3] = char(sealed[3] ^ 1);
    CHECK(!aesGcmOpen(key, iv, aad, sealed, out));  // manipulado
    CHECK(!aesGcmOpen(key, iv, aad, "corto", out));
    CHECK_EQ(fromHex("0g"), std::string());
    CHECK_EQ(fromHex("abc"), std::string());
}

static void testInflate() {
    std::cout << "Descompresión\n";
    std::string lines, out;
    for (int i = 0; i < 40; ++i) lines += "linea repetida de prueba\n";
    const std::string gz = fromHex("1f8b08000000000000ffcbc9cc4b4d54284a2d482dc94c495448495528282a4d4d4ae4ca1995180d92d1c490334cb201008a8abeefe8030000"), z = fromHex("789ccbc9cc4b4d54284a2d482dc94c495448495528282a4d4d4ae4ca1995180d92d1c490334cb2010081596978"), dyn = fromHex("1f8b08000000000000ff1d8eb111c0400cc2566135b031ec3f41ee5352086964b5cdaa4c58af8e24980db12df6766b061aeb10ac5d84dd640ea742835c593a33582eb0c15d0d06f3167b58a4972370e50e4630a5c7ad3567cd1863f75ad1b9ace5472f339c3e3bba602ef42c2dd9130fc1edbcecd366ab18e5c59cbdf98f8243b1a2e655fae0bb931fa7639499538495cf502d9a54c4dd8cfa01fe6d690a2c010000");
    CHECK(inflateAny(gz, out, 1 << 20) && out == lines);
    CHECK(inflateAny(z, out, 1 << 20) && out == lines);
    CHECK(inflateAny(dyn, out, 1 << 20));
    CHECK_EQ(out, std::string("cbebhhhgdbhaggahedbfaaa agdga dhh dfddheag bcebf g deeh gahdggcf fbh bc gfhahaegcc dad  dg ffhe ag c  dgahf d ghfgfa  fhadc cb eabbahaedebcfebcce ceehfhhbaegfgdebe dgadagcach g d hd agfgaecdaebbeecgeca adhc agdfbdgdhbge hafgeacdfcfgdebg f h dbabccc def efffbedhc bfagbgccfbgb dbefe bhebaeaabgbaddgcbh"));
    CHECK(!inflateAny(gz, out, 100));  // límite de tamaño
    CHECK(out.size() <= 100 + 258);
    CHECK(!inflateAny(dyn.substr(0, dyn.size() / 2), out, 1 << 20));
    CHECK(!out.empty());  // se conserva lo que se pudo leer
    for (size_t n = 0; n < dyn.size(); ++n) {  // datos dañados: no debe fallar ni colgarse
        std::string bad = dyn;
        bad[n] = char(bad[n] ^ 0x55);
        inflateAny(bad, out, 1 << 16);
    }
}

// Trama Ethernet + IPv4 + TCP para alimentar el almacén como lo haría la captura.
static std::string tcpFrame(bool fromClient, uint32_t seq, uint32_t ack, uint8_t flags, const std::string& data) {
    std::string p(14 + 20 + 20, '\0');
    auto put16 = [&p](size_t at, unsigned v) { p[at] = char(v >> 8); p[at + 1] = char(v); };
    auto put32 = [&put16](size_t at, uint32_t v) { put16(at, v >> 16); put16(at + 2, v & 0xffff); };
    put16(12, 0x0800);
    p[14] = 0x45;
    put16(16, unsigned(40 + data.size()));
    p[23] = 6;
    put32(fromClient ? 26 : 30, 0x0a000001);  // 10.0.0.1
    put32(fromClient ? 30 : 26, 0x01020304);  // 1.2.3.4
    put16(fromClient ? 34 : 36, 50000);
    put16(fromClient ? 36 : 34, 443);
    put32(38, seq);
    put32(42, ack);
    p[46] = 0x50;
    p[47] = char(flags);
    return p + data;
}
static void feed(FlowStore& store, const std::string& frame, double ts, int dev = 0) {
    Packet pk;
    const bool ok = parsePacket(1, reinterpret_cast<const uint8_t*>(frame.data()), frame.size(), pk);
    CHECK(ok);
    if (!ok) return;
    pk.ts = ts;
    pk.dev = dev;
    store.add(pk);
}

static void testFlows() {
    std::cout << "Reensamblado TCP\n";
    const uint32_t c0 = 0xfffffff0u, s0 = 5000;  // el número de secuencia del cliente da la vuelta
    auto open = [&](FlowStore& st) {
        feed(st, tcpFrame(true, c0, 0, 2, ""), 1.0);
        feed(st, tcpFrame(false, s0, c0 + 1, 18, ""), 1.05);
    };
    const std::string req = "GET /a HTTP/1.1\r\nHost: x.test\r\n\r\n";
    {
        FlowStore st;
        open(st);
        feed(st, tcpFrame(true, c0 + 1 + 20, s0 + 1, 24, req.substr(20)), 1.1);  // desordenado
        feed(st, tcpFrame(true, c0 + 1, s0 + 1, 24, req.substr(0, 10)), 1.2);
        feed(st, tcpFrame(true, c0 + 1, s0 + 1, 24, req.substr(0, 20)), 1.3);    // solapado
        feed(st, tcpFrame(true, c0 + 1, s0 + 1, 24, req.substr(0, 20)), 1.4);    // repetido
        feed(st, tcpFrame(true, c0 + 1, s0 + 1, 24, req), 1.4, 7);               // visto en otra interfaz
        feed(st, tcpFrame(false, s0 + 1, c0 + 1, 24, "HTTP/1.1 204 No Content\r\n\r\n"), 1.5);
        const auto l = st.list();
        CHECK_EQ(l.size(), size_t(1));
        const auto f = st.get(l[0].id);
        CHECK_EQ(f->data[0], req);
        CHECK_EQ(f->title, std::string("GET x.test/a"));
        CHECK(!f->midstream);
        CHECK(std::fabs(f->rtt - 0.05) < 1e-6);
        CHECK_EQ(f->retransmitted, uint64_t(2));
        CHECK(f->gapAt[0] == Flow::kNoGap);
        KeyLog none;
        const auto a = analyzeFlow(f, none);
        CHECK_EQ(a->http.size(), size_t(1));
        CHECK_EQ(a->http[0].status, 204);
        CHECK(std::fabs(a->http[0].tsEnd - 1.5) < 1e-6);
        Conn c;
        c.laddr = IpAddr::fromV4("\x0a\0\0\x01");
        c.raddr = IpAddr::fromV4("\x01\x02\x03\x04");
        c.lport = 50000;
        c.rport = 443;
        CHECK_EQ(st.find(c), l[0].id);
        open(st);  // mismo SYN repetido: la misma conversación
        CHECK_EQ(st.list().size(), size_t(1));
        feed(st, tcpFrame(true, 777, 0, 2, ""), 9);  // puerto reutilizado
        CHECK_EQ(st.list().size(), size_t(2));
        CHECK(st.find(c) != l[0].id);
    }
    {
        FlowStore st;  // paquete perdido por la captura: el servidor lo confirma igualmente
        open(st);
        feed(st, tcpFrame(true, c0 + 1, s0 + 1, 24, "uno"), 1.1);
        feed(st, tcpFrame(true, c0 + 1 + 6, s0 + 1, 24, "tres"), 1.2);
        feed(st, tcpFrame(false, s0 + 1, c0 + 1 + 10, 16, ""), 1.3);
        const auto f = st.get(st.list()[0].id);
        CHECK_EQ(f->data[0], std::string("unotres"));
        CHECK_EQ(f->gapAt[0], size_t(3));
    }
    {
        FlowStore st;  // la captura empieza con la conexión abierta
        feed(st, tcpFrame(false, 100, 200, 24, "datos"), 1);
        const auto f = st.get(st.list()[0].id);
        CHECK(f->midstream);
        CHECK_EQ(f->port[1], uint16_t(443));
        CHECK_EQ(f->data[1], std::string("datos"));
        feed(st, tcpFrame(true, 199, 105, 16, "x"), 2);  // keep-alive: no es contenido
        feed(st, tcpFrame(true, 200, 105, 24, "hola"), 2);
        CHECK_EQ(st.get(f->id)->data[0], std::string("hola"));
        st.flip(f->id);
        feed(st, tcpFrame(true, 204, 105, 24, "!"), 2);
        CHECK_EQ(st.get(f->id)->data[1], std::string("hola!"));
        CHECK_EQ(st.get(f->id)->port[0], uint16_t(443));
    }
    const std::string good = tcpFrame(true, 1, 1, 24, "hola");
    Packet pk;
    for (size_t n = 0; n < 54; ++n) CHECK(!parsePacket(1, reinterpret_cast<const uint8_t*>(good.data()), n, pk));
    CHECK_EQ(dnsQuestion(fromHex("1234010000010000000000000765786d706c6f04746573740000010001")), std::string());  // longitud falsa
    CHECK_EQ(dnsQuestion(fromHex("12340100000100000000000007656a656d706c6f04746573740000010001")), std::string("ejemplo.test A"));
}

static void testTls() {
    std::cout << "TLS\n";
    for (const TlsFixture& fx : kTlsFixtures) {
        FlowStore st;
        uint32_t seq[2] = {1000, 2000};
        feed(st, tcpFrame(true, 999, 0, 2, ""), 1);
        feed(st, tcpFrame(false, 1999, 1000, 18, ""), 1);
        double ts = 2;
        for (const char* turn : fx.turns) {
            if (!turn) break;
            const int d = turn[0] == 'c' ? 0 : 1;
            const std::string bytes = fromHex(turn + 1);
            CHECK(!bytes.empty());
            for (size_t i = 0; i < bytes.size(); i += 700) {  // partido en paquetes
                const std::string part = bytes.substr(i, 700);
                feed(st, tcpFrame(d == 0, seq[d], seq[1 - d], 24, part), ts);
                seq[d] += uint32_t(part.size());
            }
            ts += 2;
        }
        const auto f = st.get(st.list()[0].id);
        CHECK_EQ(f->kind, std::string("TLS"));
        CHECK_EQ(f->title, std::string("ejemplo.test"));
        std::string text = fx.keys;
        std::replace(text.begin(), text.end(), ';', '\n');

        KeyLog keys;
        TlsInfo t = decryptTls(*f, keys);
        CHECK(t.present && !t.decrypted && !t.problem.empty());
        CHECK(!keys.has(f->random));
        CHECK(keys.addText(text) >= 1);
        CHECK(keys.has(f->random));
        const auto a = analyzeFlow(f, keys);
        const bool ok = a->tls.decrypted && a->http.size() == 1;
        if (!ok) std::cout << "  " << fx.name << ": " << a->tls.cipher << " " << a->tls.problem << "\n";
        CHECK(ok);
        if (!ok) continue;
        CHECK_EQ(a->tls.problem, std::string());
        CHECK_EQ(a->http[0].url, std::string("ejemplo.test/hola?x=1"));
        CHECK_EQ(a->http[0].status, 200);
        CHECK_EQ(a->http[0].resp.body, std::string("en claro: si\n"));
        CHECK(a->http[0].tsEnd > a->http[0].ts);

        // Con una clave que no es la suya no se enseña basura.
        for (size_t i = text.size() - 1; i-- > 0;)
            if (text[i + 1] == '\n') text[i] = text[i] == '0' ? '1' : '0';
        KeyLog wrong;
        wrong.addText(text);
        t = decryptTls(*f, wrong);
        CHECK(t.plain[0].empty() && t.plain[1].empty());
        CHECK(!t.problem.empty());

        // Datos dañados en cualquier punto: no debe fallar.
        Flow bad = *f;
        for (size_t i = 0; i < bad.data[1].size(); i += 13) {
            const char old = bad.data[1][i];
            bad.data[1][i] = char(old ^ 0x81);
            decryptTls(bad, keys);
            bad.data[1][i] = old;
        }
    }
    KeyLog k;
    CHECK_EQ(k.addText("# comentario\nCLIENT_RANDOM corto abcd\nbasura\n\n"), size_t(0));
    // Archivo que otro programa va escribiendo: una línea a medias no se pierde.
    const auto path = std::filesystem::temp_directory_path() / "netanalyzer_test_claves.log";
    const std::string line = "CLIENT_RANDOM " + std::string(64, 'a') + " " + std::string(96, 'b');
    { std::ofstream(path, std::ios::binary) << line.substr(0, 50); }
    k.setFile(path.u8string());
    CHECK(!k.poll());
    { std::ofstream(path, std::ios::binary | std::ios::app) << line.substr(50) << "\n"; }
    CHECK(k.poll());
    CHECK_EQ(k.sessions(), size_t(1));
    CHECK(!k.poll());
    std::filesystem::remove(path);
    k.poll();
    CHECK(!k.error().empty());
}

static std::string h2Frame(int type, int flags, uint32_t stream, const std::string& body) {
    std::string f = {char(body.size() >> 16), char(body.size() >> 8), char(body.size()), char(type), char(flags), 0, 0, 0, char(stream)};
    return f + body;
}

static void testHttp() {
    std::cout << "HTTP\n";
    {
        const std::string data[2] = {
            "POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabcHEAD /b HTTP/1.1\r\nHost: h\r\n\r\nGET /c HTTP/1.1\r\nHost: h\r\n\r\n",
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nhola\r\n6;x=1\r\n mundo\r\n0\r\n\r\n"
            "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nHTTP/1.1 404 Not Found\r\nContent-Length: 10\r\n\r\ncorta"};
        const auto x = parseHttp(data, {{1, 0, 0, data[0].size()}, {2, 1, 0, data[1].size()}});
        CHECK_EQ(x.size(), size_t(3));
        CHECK_EQ(x[0].req.body, std::string("abc"));
        CHECK_EQ(x[0].resp.body, std::string("hola mundo"));
        CHECK(x[0].resp.complete);
        CHECK_EQ(x[1].method, std::string("HEAD"));
        CHECK(x[1].resp.body.empty());
        CHECK_EQ(x[2].status, 404);
        CHECK_EQ(x[2].resp.body, std::string("corta"));
        CHECK(!x[2].resp.complete);
    }
    {
        // HPACK: ejemplos C.4 (con Huffman y tabla dinámica) del RFC 7541.
        Hpack h;
        HttpHeaders out;
        CHECK(h.decode(fromHex("828684418cf1e3c2e5f23a6ba0ab90f4ff"), out));
        CHECK_EQ(out.size(), size_t(4));
        CHECK_EQ(out[3].first + "=" + out[3].second, std::string(":authority=www.example.com"));
        out.clear();
        CHECK(h.decode(fromHex("828684be5886a8eb10649cbf"), out));
        CHECK_EQ(out[3].second, std::string("www.example.com"));
        CHECK_EQ(out[4].first + "=" + out[4].second, std::string("cache-control=no-cache"));
        out.clear();
        CHECK(h.decode(fromHex("828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"), out));
        CHECK_EQ(out[4].first + "=" + out[4].second, std::string("custom-key=custom-value"));
        CHECK(!h.decode(fromHex("ff80808080808001"), out));  // índice desmesurado
        CHECK(!h.decode(fromHex("418cf1e3"), out));          // cortado
    }
    {
        const std::string head = fromHex("828684418cf1e3c2e5f23a6ba0ab90f4ff");
        const std::string data[2] = {
            "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + h2Frame(4, 0, 0, "") + h2Frame(1, 1, 1, head.substr(0, 5)) + h2Frame(9, 4, 1, head.substr(5)),
            h2Frame(4, 0, 0, "") + h2Frame(1, 4, 1, "\x88") + h2Frame(0, 8, 1, std::string("\x02hola\0\0", 7)) + h2Frame(0, 1, 1, "!")};
        const auto x = parseHttp(data, {{1, 0, 0, data[0].size()}, {2, 1, 0, data[1].size()}});
        CHECK_EQ(x.size(), size_t(1));
        CHECK_EQ(x[0].url, std::string("www.example.com/"));
        CHECK_EQ(x[0].status, 200);
        CHECK_EQ(x[0].resp.body, std::string("hola!"));
        CHECK(x[0].req.complete && x[0].resp.complete);
    }
}

static void testProcCard(int myPid) {
    std::cout << "Ficha de proceso\n";
    const std::unordered_map<int, ProcEntry> procs = {{10, {5, "hijo", 30}}, {5, {2, "padre", 20}}, {2, {1, "abuelo", 10}}, {1, {0, "nuevo", 99}}};
    const auto up = processAncestors(10, procs);
    CHECK_EQ(up.size(), size_t(2));  // el PID 1 es más nuevo que su supuesto hijo
    CHECK_EQ(up[1].second, std::string("abuelo"));
    const ProcExtra x = processCard(myPid, processPath(myPid));
    CHECK(x.running);
    CHECK(x.commandLine.find("netanalyzer_tests") != std::string::npos);
    CHECK(!x.user.empty());
    CHECK(x.memory > 0);
    CHECK(x.threads > 0);
    CHECK(x.cpuSeconds >= 0);
    CHECK(x.fileSize > 0);
    CHECK(std::fabs(nowSeconds() - x.started) < 3600);
    CHECK(x.fileModified > 1.5e9 && x.fileModified < nowSeconds() + 60);
    CHECK(!x.ancestors.empty());
    CHECK(!processCard(0x7ffffff0, "").running);
}

static void testUpdater() {
    std::cout << "actualizaciones\n";
    CHECK(compareVersions("1.10.0", "1.9.9") > 0);
    CHECK(compareVersions("1.2.0", "1.2.0") == 0);
    CHECK(compareVersions("1.2.0", "2.0.0") < 0);
    CHECK(compareVersions("dev", "1.0.0") < 0);
    CHECK(compareVersions("1.0.0", "") > 0);
    CHECK(compareVersions("dev", "") == 0);

    const std::string json = R"({"tag_name":"v1.3.0","body":"### Nuevo\r\n- **Uno** con [enlace](https://x.y) y `código`\r\n\r\n### Instalación\r\n- no","assets":[
        {"name":"NetAnalyzer-1.3.0-win-x64-setup.exe","size":10},{"name":"NetAnalyzer-1.3.0-win-x64-portable.exe","size":20},
        {"name":"netanalyzer-1.3.0-linux-arm64.tar.gz","size":30}]})";
    Release r;
    CHECK(parseRelease(json, PackageKind::Installer, "x64", r));
    CHECK_EQ(r.version, std::string("1.3.0"));
    CHECK_EQ(r.tag, std::string("v1.3.0"));
    CHECK_EQ(r.asset, std::string("NetAnalyzer-1.3.0-win-x64-setup.exe"));
    CHECK_EQ(r.size, uint64_t(10));
    CHECK_EQ(r.notes, std::string("Nuevo\n- Uno con enlace y código"));
    CHECK(parseRelease(json, PackageKind::Portable, "x64", r) && r.size == 20);
    CHECK(parseRelease(json, PackageKind::Tarball, "arm64", r) && r.size == 30);
    CHECK(parseRelease(json, PackageKind::Portable, "arm64", r) && r.asset.empty());
    CHECK(parseRelease(json, PackageKind::None, "x64", r) && r.asset.empty());
    CHECK(!parseRelease("no es json", PackageKind::Portable, "x64", r));
    CHECK(!parseRelease("{}", PackageKind::Portable, "x64", r));
    CHECK(!parseRelease(R"({"tag_name":"v1.3.0/../x"})", PackageKind::Portable, "x64", r));

    const std::string h1(64, 'a'), h2(64, 'B');
    const std::string sums = h1 + "  uno.exe\n" + h2 + " *dos.exe\ncorto  tres.exe\n";
    CHECK_EQ(findChecksum(sums, "uno.exe"), h1);
    CHECK_EQ(findChecksum(sums, "dos.exe"), std::string(64, 'b'));
    CHECK(findChecksum(sums, "tres.exe").empty() && findChecksum(sums, "no.exe").empty());

    // Una descarga alterada no llega a tocar el programa.
    const auto dir = std::filesystem::temp_directory_path() / "netanalyzer_test_update";
    std::filesystem::create_directories(dir);
    const std::string exe = (dir / "programa").u8string(), fresh = (dir / "nuevo").u8string();
    CHECK(writeFileAtomic(exe, "actual") && writeFileAtomic(fresh, "alterado"));
    std::string err, got;
    CHECK(!applyUpdate(PackageKind::Portable, fresh, h1, exe, dir.u8string(), err));
    CHECK(!err.empty());
    { std::ifstream(std::filesystem::u8path(exe)) >> got; }
    CHECK_EQ(got, std::string("actual"));
    std::filesystem::remove_all(dir);
}

int main() {
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    testCommon();
    testSha256();
    testTracker();
    testTrackerLimits();
    testFilter();
    testRules();
    testBeacon();
    testProcInfo();
    testHistory();
    testTraffic();
    testNetControl();
    testFileAndQueue();
    testVerdicts();
    ReputationTest::run();
    testCrypto();
    testInflate();
    testFlows();
    testTls();
    testHttp();
    testUpdater();
#ifdef _WIN32
    testProcCard(int(GetCurrentProcessId()));
#else
    testProcCard(int(getpid()));
#endif
    testCollector();
    std::cout << "\n" << (g_checks - g_failures) << "/" << g_checks << " comprobaciones correctas\n";
    return g_failures == 0 ? 0 : 1;
}

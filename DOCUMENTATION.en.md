# NetAnalyzer documentation

[Español](DOCUMENTACION.md) · [Back to the README](README.en.md)

Technical detail on NetAnalyzer: how it is built, how each part works, and how to configure, build and publish it. To install it and start using it, the [README](README.en.md) is enough.

- [Architecture](#architecture)
- [Folder structure](#folder-structure)
- [Capturing connections](#capturing-connections)
- [Name resolution](#name-resolution)
- [Filter](#filter)
- [Rules and alerts](#rules-and-alerts)
- [Processes](#processes)
- [Periodic connections](#periodic-connections)
- [Reputation](#reputation)
- [VirusTotal](#virustotal)
- [Traffic](#traffic)
- [Content and TLS keys](#content-and-tls-keys)
- [Closing and blocking](#closing-and-blocking)
- [History](#history)
- [Updates](#updates)
- [Configuration](#configuration)
- [Files and formats](#files-and-formats)
- [Building](#building)
- [Tests](#tests)
- [Publishing a version](#publishing-a-version)

## Architecture

The code is split into three layers:

| Layer | Contents | Depends on |
|---|---|---|
| `src/app` | Graphical interface with Dear ImGui and ImPlot | `core`, GLFW, OpenGL |
| `src/core` | Logic with no interface, in the `netanalyzer_core` library | `platform`, SQLite, nlohmann/json |
| `src/platform` | Whatever is specific to each operating system | Each system's API |

`core` does not depend on `app`, and the tests link only against `core`. Includes are relative to `src/` (`#include "core/tracker.h"`), so you can see which layer each header comes from.

### Threads

The interface owns the data (`Tracker`) and never waits for the network or the disk. Slow work runs in other threads, which leave their results and signal them through a generation counter:

| Thread | Task |
|---|---|
| `CollectorThread` | Queries the system's sockets on each sample |
| `Resolver` | Reverse DNS and, on Windows, reading the DNS cache |
| `Reputation` | One downloads the blocklists; another looks up each IP's organization |
| `VirusTotal` | Hashing executables and querying the API |
| `ProcInfo` | One gets the parent process and services; another, digital signatures |
| `History` | Reading and writing the database |
| `Blocker` | Firewall operations |
| `TrafficMonitor` | Receiving Windows network events |
| `Capture` | One reader per network interface and another that looks for new interfaces |
| `Inspector` | Decrypts TLS and separates the HTTP in what was captured |
| `Updater` | One per operation: looks up the latest version or downloads it |

### Drawing

After an interaction it draws at about 60 fps. When idle it redraws only when there is new data or an event, and at least once per second. While minimized it does not draw, but statistics, rules and alerts keep working.

## Folder structure

```text
NetAnalyzer/
├── .github/workflows/build.yml   CI: builds, tests and drafts the release
├── assets/                       README screenshots
├── cmake/                        Dependencies and compiler warnings
├── installer/                    Windows installer and portable
├── resources/                    Logo, icon and Windows version resource
├── src/
│   ├── app/                      Graphical interface
│   ├── core/                     Logic independent of the interface
│   └── platform/                 Code for each operating system
├── tests/tests.cpp               Automated tests
├── tools/make_logo.py            Generates the logo and the icon
├── CMakeLists.txt                Main configuration and version
└── build.bat / build.sh          One-step build
```

| File | Contents |
|---|---|
| `app/main.cpp` | Window, theme, fonts and draw loop |
| `app/app.cpp` | Tables, charts, menus, dialogs, settings and CSV export |
| `app/content.cpp` | Content, TLS keys and process card |
| `app/ui.cpp` | Shared colors and widgets |
| `app/picker.cpp` | Crosshair for choosing a program by its window (Windows) |
| `core/collector.cpp` | Sampling thread and common collector interface |
| `core/tracker.cpp` | Turns samples into events and statistics per host and process |
| `core/filter.cpp` | Filter: free text, fields and exclusions |
| `core/rules.cpp` | User rules |
| `core/beacon.cpp` | Periodic connection detection |
| `core/resolver.cpp` | From IP to name |
| `core/reputation.cpp` | Blocklists and the organization behind each IP |
| `core/virustotal.cpp` | VirusTotal client: queue, limits and cache |
| `core/procinfo.cpp` | Signature, services and parent process |
| `core/history.cpp` | SQLite history |
| `core/traffic.cpp` | Parsing of traffic events |
| `core/capture.cpp` | Packet capture with Npcap or libpcap |
| `core/flow.cpp` | Packet parsing and TCP reassembly |
| `core/tls.cpp`, `core/crypto.cpp` | Session keys and TLS decryption |
| `core/httpview.cpp`, `core/inflate.cpp` | HTTP/1.x, HTTP/2 and decompression |
| `core/inspector.cpp` | Background content analysis |
| `core/netcontrol.cpp` | Closing connections and blocking: checks and queue |
| `core/updater.cpp` | Finding and downloading new versions |
| `core/http.cpp` | Minimal HTTPS: WinHTTP on Windows, libcurl elsewhere |
| `core/sha256.cpp` | SHA-256: BCrypt on Windows, portable elsewhere |
| `core/common.cpp` | Common types (`Conn`, `IpAddr`) and text formatting |
| `platform/collector_{win,linux,macos}.cpp` | Socket reading and system utilities |
| `platform/procinfo_{win,linux,macos}.cpp` | Process data |
| `platform/traffic_{win,none}.cpp` | Traffic measurement |
| `platform/netcontrol_{win,none}.cpp` | Closing and firewall |
| `platform/updater_{win,unix}.cpp` | Installing the new version |

## Capturing connections

NetAnalyzer uses the API behind the usual commands, without running them. A sample takes a few milliseconds; the status bar shows how long the last one took.

| System | API | Equivalent to |
|---|---|---|
| Windows | `GetExtendedTcpTable` and `GetExtendedUdpTable` | `Get-NetTCPConnection` |
| Linux | `/proc/net/{tcp,tcp6,udp,udp6}` and `/proc/<pid>/fd` | `sudo netstat -tunap` |
| macOS | `libproc` (`proc_pidfdinfo`) | `sudo lsof -i -P -n` |

Windows shows every connection with its PID without administrator rights. On Linux and macOS, without root only your own user's processes are identified.

### Openings, closings and intervals

Each sample is compared with the previous one: new sockets are **openings** and missing ones are **closings**. A host's **time between requests** is the time between one opening and the next to that IP.

- Precision is that of the sampling interval. Whatever opens and closes between two samples is not seen.
- Openings detected in the same sample count as *simultaneous* and produce no interval.
- Connections that already existed at startup show `>=` in their duration, because the real one is unknown.
- PID 0 on Windows corresponds to ownerless sockets in `TIME_WAIT`. If the original process was known, it is kept.

### Memory limits

| Data | Maximum |
|---|---|
| Hosts | 5000; the oldest inactive ones are forgotten |
| Processes | 2000; same |
| Events | 5000 in total and 400 per host |
| Events visible in *Actividad* (activity) | 3000 |
| Charts | 1 hour |
| Session alerts | 500 |

## Name resolution

1. On Windows, the system DNS cache is read every 10 s, which gives the domain that was actually requested. It generates no traffic.
2. If the name is not there, and always on Linux and macOS, reverse DNS (PTR) is used. If it fails, it is retried after 10 minutes.

Many browsers use their own resolver or encrypted DNS (DoH) and do not fill the Windows cache. Many IPs also have no PTR record, or return an infrastructure name (`*.1e100.net`, `*.amazonaws.com`). When there is no name, *Conexiones* (connections) shows the organization in parentheses.

## Filter

| Syntax | Effect |
|---|---|
| `text` | Searches any column, ignoring case |
| `-text` | Excludes |
| `"with spaces"` | Literal term |
| `field:value` | Only in that field |
| `field:=value` | Exact value |

All terms must match. `pid`, `arbol` and `puerto` always need the exact value.

| Field | Aliases | Contents |
|---|---|---|
| `proc` | `proceso` | Process, and services inside `svchost.exe` |
| `pid` | — | Process identifier |
| `ip` | — | Local or remote IP |
| `puerto` | `port` | Local or remote port |
| `host` | `dominio` | Host name |
| `servicio` | `service` | `https`, `dns`, `quic`... |
| `estado` | `state` | TCP state |
| `org` | — | Organization that owns the IP |
| `pais` | `país`, `country` | Country code |
| `ruta` | `path` | Executable path |
| `proto` | — | `tcp` or `udp` |
| `firma` | `editor` | Publisher, `sin firmar` (unsigned) or `firma no válida` (invalid signature) |
| `padre` | `parent` | Parent process |
| `arbol` | `árbol`, `tree` | PID of the process or of any of its ancestors |

These also work as free text: `periodico` (periodic), `malicioso` (malicious), `sospechoso` (suspicious), the name of a blocklist, and the scope (`pública`, `privada`, `loopback`).

Each tab filters by the data it has. *Hosts / IPs*, for example, knows neither the path nor the signature, so filtering by those fields leaves it empty.

On Windows, dragging the toolbar crosshair onto a window applies `arbol:` with the PID of its program. Child processes are included because many programs, such as browsers, open their connections from them. File Explorer uses `pid:` instead, since almost everything the user opens descends from it. With `arbol:` active, *Hosts / IPs* and *Historial* are empty.

## Rules and alerts

A rule combines a filter, a name and an action: **Avisar** (alert), **Silenciar** (mute) or **Solo filtro** (filter only).

- There is one alert per rule, program and destination. Repeated connections do not alert again.
- Every connection is watched, even if the view or the filter hides it.
- A rule that excludes by data that takes a while to arrive (`-org:microsoft`) waits up to 10 s for it. If the connection closes first, it decides with whatever is available.
- A malicious IP is only muted if the rule covers every program and port that uses it. Even when muted, its row stays red.
- A rule with an empty filter cannot be saved, because it would apply to everything.

Besides rules, malicious IPs and executables raise alerts, and so do new countries if the history is on. If the window is not focused, the alert also flashes in the taskbar.

The alert log lasts as long as the session and can be exported to CSV. Rules are saved in the settings.

## Processes

Everything is obtained on your computer, without administrator rights and without using the network.

- **Editor (firma)** (publisher, signature), Windows only: who signs the executable, including the catalog signatures used by system files. "sin firmar" (unsigned) is common in free software. "firma no válida" (invalid signature) means that the file was modified or that Windows does not trust the certificate. Certificate revocation is not checked, because that would require an Internet connection.
- **Proceso padre** (parent process): what launched it. "(terminado)" (ended) means that process no longer exists.
- **Services**, Windows only: those inside each `svchost.exe` (`Dnscache`, `BITS`...).

The **process card** (*Ficha del proceso*, right-click) also gathers the command line, user, rights, version, CPU, memory, threads, start time, the whole chain of processes that launched it and its connections. Some data may be missing for protected processes or those of another user.

## Periodic connections

The **Regularidad** (regularity) column shows, from 0 to 100, how alike the intervals between connections to the same IP are. From 80 up it is considered periodic and the period is shown too, for example `60.0 s · 97 %`.

- Intervals are compared with their median, so a single pause does not spoil the result.
- At least 7 new connections are needed. The latest 64 are used.
- The shortest detectable period is 5 s or 5 times the sampling interval, whichever is greater.
- It looks at the IP, not the process, and does not analyze localhost.
- It does not detect programs that keep a single connection open or that change IP on every contact.

This is typical of malware polling its control server, but also of telemetry, updaters and email. That is why it does not count as an alert. To be alerted, create a rule such as `periodico firma:"sin firmar"`.

## Reputation

The lists are downloaded at startup and every 6 hours, and checked locally:

| List | Contents | Result |
|---|---|---|
| [Feodo Tracker](https://feodotracker.abuse.ch/) (abuse.ch) | Botnet control servers | malicioso (malicious) |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) (IPv4 and IPv6) | Hijacked networks or networks run by cybercriminals | malicioso (malicious) |
| [IPsum](https://github.com/stamparm/ipsum) level 3 | IPs found on 3 or more blocklists | malicioso (malicious) |
| [Emerging Threats](https://rules.emergingthreats.net/) | Compromised machines | sospechoso (suspicious) |
| [CINS Army](https://cinsscore.com/) | Attackers and scanners | sospechoso (suspicious) |
| [blocklist.de](https://www.blocklist.de/) | Attackers and scanners | sospechoso (suspicious) |
| [Tor](https://check.torproject.org/torbulkexitlist) | Tor exit nodes | Tor |

The organization, autonomous system and country are requested over DNS from [Team Cymru](https://www.team-cymru.com/ip-asn-mapping). Like reverse DNS, that lookup does send the IP. The country is where the network is registered, not always where the server is. Only public IPs are checked.

## VirusTotal

It uses API v3 with the user's key. It is off by default.

- **Public IPs**: verdict, organization and country.
- **Executables with connections**: their SHA-256 is computed and the report is looked up. The file is never uploaded.

| Result | Condition |
|---|---|
| malicioso (malicious, red) | 3 or more engines flag it as malicious |
| sospechoso (suspicious, orange) | 1 or 2 flag it as malicious, or any as suspicious |
| limpio (clean, green) | None |
| desconocido (unknown) | VirusTotal has never seen the file |
| sin acceso (no access) | The executable could not be read |

The cell shows `detections/engines`, for example `0/72`.

- **Limits**: 4 lookups per minute and 500 per day, those of the free plan. You can change them in the same window.
- **Cache**: 24 h for IPs and 7 days for executables. **Vaciar caché** (clear cache) deletes it.
- **Errors**: on a 429 it waits one minute; if the key is rejected (401 or 403), it stops until the key is changed; anything else is retried after 10 minutes.

## Traffic

Windows only, as administrator. The data comes from an ETW session of the `Microsoft-Windows-Kernel-Network` provider, without installing drivers and without seeing the content.

- It counts from when measuring starts, not from when the connection was opened.
- Speed is smoothed with an average of about 2 s.
- UDP traffic is added to the program and its socket. It is only added to the host if there is or was a TCP connection to it, and it is not kept in the history, because those sockets have no fixed destination.
- The total in the status bar does not include localhost.
- Only one NetAnalyzer window can measure at a time.

## Content and TLS keys

The **Contenido** (content) tab shows what each program on this computer sends and receives. It uses [Npcap](https://npcap.com/) on Windows and `libpcap` on Linux and macOS; they are not bundled, the installed one is loaded. Without it, the rest of the program works as usual.

- Capturing is always off when the program opens. What is captured stays in memory only, except what you save by hand.
- It does not enable promiscuous mode: traffic from other computers is not visible.
- Npcap can capture without administrator rights, unless it was installed with restricted access. Linux and macOS usually need root.
- Unencrypted traffic (HTTP, DNS...) is shown directly.

### Decrypting TLS

It needs the keys of each session, which only the connecting program knows. The `SSLKEYLOGFILE` format is supported, the same one Wireshark uses:

1. **Open a program logging its keys**, from *Claves TLS...* or by right-clicking a process. A browser must be fully closed first.
2. **Use a key file** that another program already writes. If the `SSLKEYLOGFILE` variable exists, it is used automatically.
3. **Paste keys**, one per line.

Capturing must be running when the connection opens, because its initial handshake is needed. Keys can be added later.

| Decrypted | Not decrypted |
|---|---|
| TLS 1.2 and 1.3 with AES-GCM, ChaCha20-Poly1305 and AES-CBC | TLS 1.1 and older, and other ciphers |
| HTTP/1.x and HTTP/2, with gzip and deflate bodies | HTTP/3 (QUIC), SSH and br or zstd bodies |
| Programs that support `SSLKEYLOGFILE`: Chrome, Firefox, curl with OpenSSL... | Programs that use the Windows TLS (Schannel) |

A server's private key does not help: with current key exchange it cannot decrypt captured traffic.

A record is only shown if its authentication is correct: a wrong key gives a warning, not garbage.

### Limits

Up to 4 MB per direction of each conversation, 256 MB in total and 5000 conversations are kept; then the oldest are forgotten. For QUIC, 64 KB are kept. IP fragments are not reassembled. A connection shorter than the sampling interval may appear without a process.

## Closing and blocking

Windows only, as administrator. Confirmation is always requested.

- **Closing a connection** uses `SetTcpEntry`, which only supports TCP over IPv4.
- **Blocking** an IP or a program creates two rules in Windows Firewall, one inbound and one outbound, in every profile and inside the `NetAnalyzer` group. If one fails, the other is not left behind.
- The **Bloqueos** (blocks) tab shows and removes only the rules in that group. You can also see them in *Windows Defender Firewall with Advanced Security*.
- `svchost.exe`, `services.exe`, `lsass.exe`, `wininit.exe`, `winlogon.exe` and `csrss.exe` cannot be blocked, because that would leave the computer without a network. Neither can localhost or addresses that do not belong to another machine.
- A program is blocked by path: if an update moves it to another folder, the block no longer applies.
- If Windows Firewall is off or you use a different one, the block may have no effect. If an organization manages it, NetAnalyzer says so and does not create the rule.

**Terminar proceso** (end process) works on every system, as long as you have rights over that process.

## History

It is off by default because it stores what the computer connects to.

- It stores a summary per hour, program and destination, not every connection. Localhost is not recorded.
- It only records while NetAnalyzer is open, even if minimized.
- It expires after 30 days (or 7, 90 or 365). **Vaciar...** (clear) deletes it immediately, and deleted data is overwritten inside the file.
- After turning it off, what was saved can still be viewed until it expires.
- The tab shows at most the 20,000 most recent destinations.
- **Avisar de países nuevos** (alert on new countries) alerts the first time a program talks to a country. It starts one day after first seeing the program and only remembers what is still in the history.

## Updates

**Actualizaciones**, in the status bar, queries `releases/latest` in the GitHub API, which returns neither drafts nor pre-releases. If that version is higher than the installed one, it offers the file for this computer and its architecture:

| How it is set up | File | What installing does |
|---|---|---|
| Windows installer | `setup.exe` | Runs it without questions in the same folder and reopens the program |
| Windows portable | `portable.exe` | Swaps the `.exe` for the new one, under the same name, and opens it |
| Linux | `tar.gz` | Extracts the executable with `tar`, replaces it and opens it |
| macOS | — | Only tells you; no executable is published |

- It counts as installed if the program's folder is the one the installer recorded in the Windows registry.
- Downloading and installing are two steps, both started by the user. Only the lookup is automatic: on opening and every 24 hours.
- The file is compared with `SHA256SUMS` when downloaded and again when installed. That catches damaged downloads but does not replace a signature: the hash comes from the same release, so the trust lies in GitHub and HTTPS.
- The download goes to `%TEMP%\NetAnalyzer-update` or, for the portable version and Linux, to `<executable>.update` next to the program. It is deleted when the new version opens.
- If the executable cannot be replaced, the current one is kept.
- On Linux only the executable is changed, and permissions granted with `setcap` are lost.
- If NetAnalyzer is running as administrator, the new version opens that way too.

## Configuration

Settings are changed from the interface and saved automatically:

| System | File |
|---|---|
| Windows | `%APPDATA%\NetAnalyzer.ini` |
| Linux | `$XDG_CONFIG_HOME/netanalyzer.ini` or `~/.config/netanalyzer.ini` |
| macOS | `~/Library/Preferences/netanalyzer.ini` |

It is a Dear ImGui `.ini` file. Tables store their columns there, and NetAnalyzer uses the `[NetAnalyzer][Settings]` section:

| Key | Default | Meaning |
|---|---|---|
| `Interval` | `1.00` | Seconds between samples (0.25 to 10) |
| `Tcp`, `Udp` | `1` | Show each protocol |
| `OnlyEstablished` | `0` | Only established TCP connections |
| `Listening` | `0` | Listening sockets and UDP without a destination |
| `Localhost` | `1` | Connections to the computer itself |
| `Dns` | `1` | Resolve names |
| `HostsOnlyActive` | `0` | In *Hosts*, only active ones |
| `GroupByDomain` | `0` | Group the bar chart by domain |
| `ProcsOnlyActive` | `1` | In *Procesos*, only those with connections |
| `Span` | `1` | *Actividad* window: 0 = 1 min, 1 = 5 min, 2 = 15 min, 3 = 1 hour |
| `Reputation` | `1` | Blocklists and organization |
| `VtEnabled` | `0` | VirusTotal |
| `VtPerMinute`, `VtPerDay` | `4`, `500` | Lookup limits |
| `VtKey` | empty | API key, unencrypted |
| `Traffic` | `1` | Measure traffic when running as administrator |
| `History` | `0` | Save the history |
| `HistoryDays` | `30` | Days to keep it (1 to 3650) |
| `NewCountry` | `1` | Alert on new countries |
| `HistoryRange` | `0` | Period shown: 0 = 24 hours, 1 = 7 days, 2 = 30 days, 3 = everything |
| `UpdateCheck` | `1` | Look for new versions on opening and every 24 hours |
| `KeyLogFile` | empty | TLS key file chosen by the user |
| `Rule` | — | One line per rule |

Edit it with NetAnalyzer closed: it is written again on exit.

### Command line

| Option | Effect |
|---|---|
| `--tab=N` | Opens on a tab: 0 Conexiones, 1 Hosts / IPs, 2 Procesos, 3 Actividad, 4 Reglas y alertas, 5 Historial, 6 Bloqueos (Windows only), 7 Contenido |
| `--updated` | Internal use: the updater passes it when opening the version it has just installed |

## Files and formats

All of them except the CSV files live in the settings folder. Both caches are written to a temporary file that is then renamed, so they are not corrupted if the program closes halfway through.

| File | Contents |
|---|---|
| `NetAnalyzer.ini` / `netanalyzer.ini` | Settings, rules and API key |
| `netanalyzer_listas.txt` | Downloaded blocklists |
| `netanalyzer_virustotal.tsv` | VirusTotal cache and daily usage |
| `netanalyzer_historial.db` | History (SQLite, WAL mode) |
| `netanalyzer_claves.log` | TLS keys of programs opened from NetAnalyzer. Deleted when it closes |
| `netanalyzer_<tab>_<date>.csv` | Exports, in the folder it is run from |

### Rules

`Rule=action|enabled|name<TAB>filter`, where the action is 0 (filter only), 1 (alert) or 2 (mute):

```text
Rule=1|1|Escritorio remoto	puerto:3389
```

### CSV

UTF-8 with BOM, separated by commas. It exports the current tab with the filter applied; in *Reglas y alertas*, the full alert log.

### Blocklists

Each list starts with `#list<TAB>id<TAB>date`, followed by one IP or network per line.

### VirusTotal cache

Tab-separated fields:

- Result: `key`, `found` or `unknown`, date, malicious, suspicious, harmless, undetected, owner and country. The key is `ip:<ip>` or `file:<sha256>`.
- `#quota`: day and lookups used.
- `#hash`: `path|size|date` and SHA-256, to avoid reading executables again.

### History database

One table, `visits`, with primary key `(hour, proc, path, ip, port, proto)`:

| Column | Contents |
|---|---|
| `hour` | Hours since 1970 |
| `proc`, `path` | Process and path |
| `ip`, `port`, `proto` | Destination; `proto` is 0 (TCP) or 1 (UDP) |
| `host`, `org`, `country` | Name, organization and country |
| `first`, `last` | First and last time, in seconds since 1970 |
| `count` | Connections opened |
| `bytes_in`, `bytes_out` | Bytes, if traffic was being measured |

## Building

The requirements and commands for each system are in the [README](README.en.md#-installation-guide-). `build.bat` and `build.sh` are equivalent to:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
```

The executable ends up in `build/Release`. On Windows it includes the C++ runtime, so it does not need the Visual C++ Redistributable.

| CMake option | Default | Effect |
|---|---|---|
| `NETANALYZER_TESTS` | `ON` | Build the tests |
| `NETANALYZER_WARNINGS_AS_ERRORS` | `OFF` | Treat warnings as errors |

| Dependency | Version | Use |
|---|---|---|
| GLFW | 3.4 | Window and input |
| Dear ImGui | 1.90.9 | Interface |
| ImPlot | 0.16 | Charts |
| SQLite | 3.55.0 | History |
| nlohmann/json | 3.11.3 | VirusTotal responses |

On Linux and macOS it also links against the system's libcurl.

### Logo

`python tools/make_logo.py` generates `resources/logo.png` and `resources/netanalyzer.ico`; it requires Pillow. On Linux the window icon is drawn in code in `src/app/main.cpp`: if you change the design, change it in both places.

## Tests

```sh
ctest --test-dir build -C Release --output-on-failure
```

There are about 670 checks on Windows, with no dependencies and no network. They cover addresses, SHA-256, tracker, filter, rules, periodicity, processes, history, traffic, content, TLS decryption, HTTP, blocking, blocklists, verdicts, updates and the system's real collector. They create no firewall rules and do not test the interface.

The TLS samples in `tests/tls_fixtures.h` are generated with `tests/make_tls_fixtures.py`; there is no need to repeat it to build.

CI (`.github/workflows/build.yml`) builds and tests on every push to `main` and on every pull request:

| Job | System | Package |
|---|---|---|
| Windows x64 | `windows-latest` | `win-x64-setup.exe`, `win-x64-portable.exe` |
| Windows x86 | `windows-latest` | `win-x86-setup.exe`, `win-x86-portable.exe` |
| Windows ARM64 | `windows-11-arm` | `win-arm64-setup.exe`, `win-arm64-portable.exe` |
| Linux x64 | `ubuntu-22.04` | `linux-x64.tar.gz` |
| Linux ARM64 | `ubuntu-22.04-arm` | `linux-arm64.tar.gz` |
| macOS (universal) | `macos-15-intel` | — |

On Windows it also installs and uninstalls the result; on Linux it opens the application from the package, on a virtual display. On macOS it only builds and tests.

### Packaging on Windows

`installer/package.ps1` copies the portable, builds the installer with [Inno Setup](https://jrsoftware.org/isinfo.php) 6 (`installer/netanalyzer.iss`) and checks the architecture and metadata:

```powershell
installer\package.ps1 -Arch x64 -Exe build\Release\NetAnalyzer.exe -Iscc "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
```

The installer's `AppId` must never change: it is what makes each version update the previous one.

## Publishing a version

1. Change the version in `project(NetAnalyzer VERSION X.Y.Z ...)`, in `CMakeLists.txt`. The title, the status bar and the `.exe` properties take it from there.
2. In `CHANGELOG.md`, turn *Sin publicar* (unreleased) into `X.Y.Z — YYYY-MM-DD`.
3. Update the version badge and the file names in `README.md` and `README.en.md`.
4. Push a tag that starts with `v`:

	```sh
	git tag vX.Y.Z
	git push origin vX.Y.Z
	```

If every build succeeds, GitHub Actions creates a **draft** release with all the files and `SHA256SUMS`. The description comes from that version's section in `CHANGELOG.md` and from `.github/release-install.md`. Check it and publish it by hand. A tag without the `v`, such as `1.0.0`, does not trigger the process.

The executables are not signed.

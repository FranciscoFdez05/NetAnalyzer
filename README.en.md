<p align="center">
	<a href="README.md"><img src="https://img.shields.io/badge/Espa%C3%B1ol-30363D?style=for-the-badge" alt="Leer en español" /></a>
	<a href="README.en.md"><img src="https://img.shields.io/badge/English-238636?style=for-the-badge" alt="English (current language)" /></a>
</p>

<p align="center">
	<img src="resources/logo.png" alt="NetAnalyzer logo" width="140" />
</p>

<h1 align="center">NetAnalyzer</h1>

<p align="center">
	<a href="https://github.com/FranciscoFdez05/NetAnalyzer/releases/latest"><img src="https://img.shields.io/badge/version-1.3.0-3DDC97" alt="Version 1.3.0" /></a>
	<a href="https://github.com/FranciscoFdez05/NetAnalyzer/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/FranciscoFdez05/NetAnalyzer/build.yml?branch=main&label=CI&logo=github" alt="CI status" /></a>
	<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license" /></a>
</p>

<p align="center">
	<img src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4" alt="Windows 10 and 11" />
	<img src="https://img.shields.io/badge/Linux-compatible-E95420" alt="Linux compatible" />
	<img src="https://img.shields.io/badge/architecture-x64%20%7C%20x86%20%7C%20ARM64-6E7681" alt="x64, x86 and ARM64 architectures" />
	<img src="https://img.shields.io/badge/C%2B%2B-17-00599C" alt="C++17" />
	<img src="https://img.shields.io/badge/CMake-3.20%2B-064F8C" alt="CMake 3.20 or later" />
</p>

NetAnalyzer shows in real time which programs on your computer use the network, which hosts they connect to and how often, in the style of Process Explorer or TCPView. It is for anyone who wants to keep an eye on their own machine or look into a suspicious connection. On Windows you can install it or use it as a single portable executable.

> [!NOTE]
> NetAnalyzer is an independent project. It is not an official VirusTotal product, nor is it endorsed by that company.

<p align="center">
	<img src="assets/preview.png" alt="NetAnalyzer main window" width="840" />
</p>

## ✨ Features ✨

- **Connections** (*Conexiones*): every TCP and UDP socket with its process, PID, IP and port, service, domain, state, scope and duration.
- **Hosts / IPs**: most frequent destinations, connections per minute and time between requests, with a bar chart, a histogram and a history for each host.
- **Processes** (*Procesos*): which programs use the network, how many connections they have and how many hosts they talk to.
- **Activity** (*Actividad*): live charts of new and active connections, plus a log of openings and closings.
- **Reputation** (*Reputación*): flags IPs found on public blocklists and shows the organization that owns each one, with no API key.
- **VirusTotal** (optional): checks public IPs and executables using your own free API key. It never uploads files.
- **Who each process is**: its parent process and, on Windows, the publisher that signed the executable and the services inside each `svchost.exe`.
- **Periodic connections**: points out hosts that are contacted at regular intervals.
- **Rules and alerts** (*Reglas y alertas*): alert on, mute or save your own filters.
- **History** (*Historial*, optional): keeps an hourly summary of each program and destination on your computer.
- **Traffic** (*Tráfico*; Windows, as administrator): speed and total for each connection, program and host.
- **Content** (*Contenido*; with Npcap or libpcap): what each program sends and receives. HTTP is shown directly; HTTPS, with the program's TLS keys, as in Wireshark.
- **Crosshair** (Windows): drag it onto a window to see only that program's connections.
- **Process card** (*Ficha del proceso*): command line, user, rights, CPU, memory, who launched it and its connections.
- **Close and block** (Windows, as administrator): drops a connection, or blocks an IP or a program in the firewall.
- **Updates** (*Actualizaciones*): tells you when there is a new version on GitHub and installs it when you ask.
- Per-field filtering, CSV export, a taskbar alert when something malicious shows up, and settings remembered between sessions.

The interface is only available in Spanish.

## 🖥 Requirements

**To use it**

| System | Status | Needs |
|---|---|---|
| Windows 10 or 11 (x64) | Tested | Nothing else. Administrator only to measure traffic, close and block |
| Windows 10 (x86) | Tested on 64-bit Windows | Same as x64 |
| Windows 11 (ARM64) | CI builds it and passes the tests; the interface has not been tried | Same as x64 |
| Linux (x64 and ARM64) | CI builds it, passes the tests and opens the window on Ubuntu 22.04; everyday use has not been tried | OpenGL 3.0 and `libcurl`. Root to see other users' processes |
| macOS | CI builds it and passes the tests; no executable is published | Building it |

**To build it**

- CMake 3.20 or later and a C++17 compiler.
- On Windows, Visual Studio 2022 or later with *Desktop development with C++*.
- An Internet connection the first time: CMake downloads GLFW, Dear ImGui, ImPlot, SQLite and nlohmann/json, with pinned versions and hashes.

## 📦 Installation guide ⚙

Download the file for your system from the [latest release](https://github.com/FranciscoFdez05/NetAnalyzer/releases/latest):

| System | File ending in |
|---|---|
| Windows, installer | `win-x64-setup.exe` |
| Windows, portable | `win-x64-portable.exe` |
| Windows on ARM | `win-arm64-…` |
| 32-bit Windows | `win-x86-…` |
| Linux | `linux-x64.tar.gz` or `linux-arm64.tar.gz` |

### Windows: installer

Open the file and follow the steps. It does not ask for administrator rights, adds NetAnalyzer to the Start menu and, if it was already installed, updates it and keeps your settings. Remove it from *Settings > Apps*.

### Windows: portable

It is a single file: download it and open it. Settings are stored in your user profile, as with the installer.

The executables are not digitally signed, so Windows SmartScreen may show a warning. You can check the download against `SHA256SUMS`, on the same page:

```powershell
Get-FileHash .\NetAnalyzer-1.3.0-win-x64-setup.exe
```

### Linux: executable

It needs OpenGL 3.0 and `libcurl`.

```sh
tar -xzf netanalyzer-1.3.0-linux-x64.tar.gz
./netanalyzer-1.3.0-linux-x64/NetAnalyzer
```

### Updating

Click **Actualizaciones** in the status bar: it looks for the latest version, shows what is new and, if you want, downloads, checks and installs it. Your settings are kept. The portable version is replaced in its own folder and keeps its file name, even if that name includes the old version.

Versions 1.2.0 and earlier do not have this option: download the new one by hand once.

### Windows: build

```bat
git clone https://github.com/FranciscoFdez05/NetAnalyzer.git
cd NetAnalyzer
build.bat
build\Release\NetAnalyzer.exe
```

### Linux: build

1. Install the dependencies.

	Debian or Ubuntu:

	```sh
	sudo apt install build-essential cmake libgl-dev libx11-dev libxrandr-dev libxinerama-dev \
	                 libxcursor-dev libxi-dev libwayland-dev libxkbcommon-dev wayland-protocols \
	                 libcurl4-openssl-dev
	```

	Fedora (untested list):

	```sh
	sudo dnf install gcc-c++ cmake mesa-libGL-devel libX11-devel libXrandr-devel libXinerama-devel \
	                 libXcursor-devel libXi-devel wayland-devel libxkbcommon-devel wayland-protocols-devel \
	                 libcurl-devel
	```

2. Build and run.

	```sh
	git clone https://github.com/FranciscoFdez05/NetAnalyzer.git
	cd NetAnalyzer
	./build.sh
	./build/Release/NetAnalyzer
	```

3. Without root, only your own user's processes are identified. To see them all, pick one option:

	```sh
	# As root, keeping your graphical session
	sudo -E ./build/Release/NetAnalyzer

	# Or without running the interface as root
	sudo setcap cap_sys_ptrace,cap_dac_read_search+ep ./build/Release/NetAnalyzer
	./build/Release/NetAnalyzer
	```

### macOS: build

No executable is published and the interface has not been tried. To build it: `xcode-select --install`, `brew install cmake`, `./build.sh` and `sudo ./build/Release/NetAnalyzer`.

## 📋 User guide 🕹

### Getting started

1. Open NetAnalyzer. The **Conexiones** (connections) tab starts filling up on its own: new connections in green, closing ones in red.
2. Type in the filter to narrow things down, for example `proc:chrome puerto:443`.
3. On Windows, drag the crosshair in the toolbar onto a program's window to see only its connections and those of its child processes.
4. Right-click a row to copy, filter, look up the IP on ipinfo.io, AbuseIPDB or VirusTotal, create a rule, close the connection, block, or end the process.
5. In **Hosts / IPs**, select a destination to see how often it is contacted and by which programs.

<p align="center">
	<img src="assets/hosts.png" alt="Hosts / IPs tab with a periodic destination and its interval histogram" width="840" />
</p>

### Row colors

| Color | Meaning |
|---|---|
| Green | New connection (3 s) |
| Light red | Closed connection (visible for about 4 s) |
| Strong red | Malicious IP or executable |
| Violet | Matches one of your alert rules |
| Orange | Suspicious IP or executable |

### Shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl+F` | Go to the filter |
| `Ctrl+P` | Pause or resume |
| `F5` | Sample now |
| `Ctrl+S` | Export the current tab to CSV |
| `Ctrl+1` … `Ctrl+8` | Switch tabs |
| `Ctrl+C` | Copy the selected connection |

### Filter

Terms separated by spaces are combined and apply to every data tab.

| Example | Shows |
|---|---|
| `chrome 443` | Rows with both texts, in any column |
| `-svchost` | Everything except what contains `svchost` |
| `proc:chrome puerto:443` | Only in that field (`pid:` and `puerto:` need the exact value) |
| `-estado:TIME_WAIT org:google` | Exclusion by field |
| `ruta:"program files"` | Text with spaces |
| `ip:=1.2.3.4` | Exact value (without `=` it also finds `1.2.3.45`) |
| `firma:"sin firmar" ruta:appdata` | Programs in AppData with no digital signature |
| `arbol:1234` | The process with that PID and everything it launched |
| `periodico` | Connections at regular intervals |
| `malicioso` or `sospechoso` | Whatever the blocklists or VirusTotal flag as malicious or suspicious |

Fields: `proc`, `pid`, `ip`, `puerto` (port), `host`, `servicio` (service), `estado` (state), `org`, `pais` (country), `ruta` (path), `proto`, `firma` (signature), `padre` (parent) and `arbol` (process tree). `proc` also searches the services inside `svchost.exe` (`proc:dnscache`).

### Rules and alerts

A rule is a filter with a name. Create one in the **Reglas y alertas** tab, from the **Filtros** (filters) button, or by right-clicking a connection.

| Action | Effect |
|---|---|
| Avisar (alert) | Alerts once per program and destination, and marks its rows in violet |
| Silenciar (mute) | Whatever matches raises no alert and is not counted as one |
| Solo filtro (filter only) | Saved in the **Filtros** menu |

Rules watch every connection, even those hidden by the filter or the view.

<p align="center">
	<img src="assets/rules.png" alt="Rules and alerts tab with an active rule and its alerts" width="840" />
</p>

### Reputation and VirusTotal

**Reputación** downloads seven public blocklists at startup and every 6 hours, and checks IPs on your computer. "sin reportes" (no reports) does not guarantee that an IP is safe: look at the **Organización** (organization) too.

To turn on **VirusTotal**:

1. Create a free account at [virustotal.com](https://www.virustotal.com/gui/join-us) and copy the API key from your profile.
2. Click **VirusTotal**, at the top right, tick the consent checkbox and paste the key.

An IP or executable is shown in red if 3 or more engines detect it, and in orange if 1 or 2 do or any engine considers it suspicious. "desconocido" (unknown) means VirusTotal has never seen the file.

### Traffic, closing and blocking

Windows only, as administrator. If you click **Tráfico** or choose one of these actions without the rights, NetAnalyzer offers to restart with them.

- **Tráfico** adds the *Bajada* (download), *Subida* (upload) and *Transferido* (transferred) columns. It counts from when measuring starts, not from when the connection was opened, and it cannot see the content.
- **Cerrar esta conexión** (close this connection) drops it immediately (TCP over IPv4 only). The program can connect again.
- **Bloquear esta IP** (block this IP) or **este programa** (this program) creates two rules in Windows Firewall. **They stay active even if you close or delete NetAnalyzer**: remove them in the **Bloqueos** (blocks) tab.

### Content and HTTPS

1. Install [Npcap](https://npcap.com/) if you do not already have Wireshark. Linux needs `libpcap`.
2. On the **Contenido** tab, click **Capturar contenido** (capture content). Only connections opened from then on can be read properly.
3. Pick a conversation, or double-click one in *Conexiones*. HTTP and other unencrypted traffic is readable right away.
4. For HTTPS, close the browser, click **Claves TLS...** (TLS keys) and open it from there. You can also give an `SSLKEYLOGFILE` file or paste the keys.

<p align="center">
	<img src="assets/content.png" alt="Contenido tab with a decrypted HTTPS request" width="840" />
</p>

HTTP/3 (QUIC) and programs that use the Windows TLS are not decrypted. More details in the [documentation](DOCUMENTATION.en.md#content-and-tls-keys).

> [!WARNING]
> The content may include passwords and cookies. It is kept in memory only; be careful with what you copy, save or share.

### Settings

They are saved automatically to `%APPDATA%\NetAnalyzer.ini` (Windows) or `~/.config/netanalyzer.ini` (Linux).

| Setting | Default | Options |
|---|---|---|
| Muestreo (sampling) | 1 s | 0.25, 0.5, 1, 2, 5 or 10 s |
| TCP, UDP, Localhost | On | — |
| Solo ESTABLISHED (only ESTABLISHED) | Off | — |
| Escuchas / UDP sin destino (listening / UDP without destination) | Off | — |
| Resolver nombres (resolve names) | On | — |
| Reputación (reputation) | On | — |
| Tráfico (traffic) | On, if administrator | — |
| VirusTotal | Off | 4 lookups per minute and 500 per day, adjustable |
| Guardar historial (save history) | Off | Keep 7, 30 (default), 90 or 365 days |
| Avisar de países nuevos (alert on new countries) | On, if history is on | — |
| Buscar versiones nuevas (look for new versions) | On | — |

### Privacy

- Blocklists and digital signatures are checked on your computer.
- **Resolver nombres** sends each remote IP to your DNS server, and **Reputación** asks [Team Cymru](https://www.team-cymru.com/ip-asn-mapping) over DNS for the organization behind each public IP.
- **VirusTotal** receives public IPs and the SHA-256 hash of executables, only if you turn it on.
- **Buscar versiones nuevas** (look for new versions) asks GitHub on opening and every 24 hours. GitHub sees your IP and the version you use; nothing else is sent.
- The history is an unencrypted SQLite file that never leaves your computer. It stores no content or visited pages.
- Captured **content** and TLS keys never leave your computer. Content stays in memory and is only written if you save it; the keys of programs opened from NetAnalyzer are deleted when it closes.
- The API key is stored unencrypted in the settings file.

### Limitations

- **Very short connections**: those that open and close between two samples are not seen. Lower the sampling interval if they matter to you.
- **UDP**: most of it (DNS, QUIC, mDNS) uses sockets with no fixed destination. *Escuchas / UDP sin destino* shows them, but without the remote IP.
- **URLs**: they are encrypted under HTTPS; only the IP and, if known, the name are shown, unless you decrypt the [content](#content-and-https).
- **Periodic connections**: they are a clue, not proof. Telemetry, updaters and email do it too.

### Common problems

| Problem | Cause and fix |
|---|---|
| A host has no name, or an infrastructure one (`*.1e100.net`) | The browser uses its own encrypted DNS, which leaves only reverse DNS, and many IPs do not have it |
| *Bajada* and *Subida* are missing | It is not running as administrator, or another NetAnalyzer window is already measuring |
| A block has no effect | Windows Firewall is off, you use a different one, or the program moved to another folder when it updated |
| Process names are missing on Linux | They belong to other users: use `sudo -E` or `setcap` |
| VirusTotal shows "en cola" (queued) | The free plan allows 4 lookups per minute; they will be resolved in turn |
| It cannot update | The program folder is not writable: move it elsewhere or download the version by hand |
| On Linux, processes are missing after updating | Permissions granted with `setcap` are lost when the executable changes: apply them again |

### Documentation

- [Full documentation](DOCUMENTATION.en.md)
- [Changelog](CHANGELOG.md)

## 🤝 Contributing 🤝

1. Open an [issue](https://github.com/FranciscoFdez05/NetAnalyzer/issues) to discuss bugs or large changes.
2. Create a branch, make the change and add tests if it affects `src/core`.
3. Build without warnings and pass the tests:

	```sh
	ctest --test-dir build -C Release --output-on-failure
	```

4. Note the change under *Sin publicar* in [CHANGELOG.md](CHANGELOG.md) and open a pull request. CI builds and tests on Windows, Linux and macOS.

To publish a version, change the number in `CMakeLists.txt` and push a `vX.Y.Z` tag: GitHub Actions prepares a draft release if every build succeeds. The details are in the [documentation](DOCUMENTATION.en.md#publishing-a-version).

## 📜 License

[MIT](LICENSE).

NetAnalyzer includes [Dear ImGui](https://github.com/ocornut/imgui), [ImPlot](https://github.com/epezent/implot) and [nlohmann/json](https://github.com/nlohmann/json) (MIT), [GLFW](https://www.glfw.org/) (zlib) and [SQLite](https://www.sqlite.org/) (public domain). Their licenses are in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) and, inside the program, under **Licencias** in the status bar. The blocklists and external services belong to their authors and have their own terms. The trademarks mentioned belong to their owners.

---

<p align="center">Developed with ❤ by <a href="https://github.com/FranciscoFdez05">Francisco</a></p>

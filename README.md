<p align="center">
	<a href="README.md"><img src="https://img.shields.io/badge/Espa%C3%B1ol-238636?style=for-the-badge" alt="Español (idioma actual)" /></a>
	<a href="README.en.md"><img src="https://img.shields.io/badge/English-30363D?style=for-the-badge" alt="Read in English" /></a>
</p>

<p align="center">
	<img src="resources/logo.png" alt="Logo de NetAnalyzer" width="140" />
</p>

<h1 align="center">NetAnalyzer</h1>

<p align="center">
	<a href="https://github.com/FranciscoFdez05/NetAnalyzer/releases/latest"><img src="https://img.shields.io/badge/versi%C3%B3n-1.3.0-3DDC97" alt="Versión 1.3.0" /></a>
	<a href="https://github.com/FranciscoFdez05/NetAnalyzer/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/FranciscoFdez05/NetAnalyzer/build.yml?branch=main&label=CI&logo=github" alt="Estado del CI" /></a>
	<a href="LICENSE"><img src="https://img.shields.io/badge/licencia-MIT-blue" alt="Licencia MIT" /></a>
</p>

<p align="center">
	<img src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4" alt="Windows 10 y 11" />
	<img src="https://img.shields.io/badge/Linux-compatible-E95420" alt="Compatible con Linux" />
	<img src="https://img.shields.io/badge/arquitectura-x64%20%7C%20x86%20%7C%20ARM64-6E7681" alt="Arquitecturas x64, x86 y ARM64" />
	<img src="https://img.shields.io/badge/C%2B%2B-17-00599C" alt="C++17" />
	<img src="https://img.shields.io/badge/CMake-3.20%2B-064F8C" alt="CMake 3.20 o posterior" />
</p>

NetAnalyzer muestra en tiempo real qué programas de tu equipo usan la red, a qué hosts se conectan y cada cuánto lo hacen, al estilo de Process Explorer o TCPView. Es para quien quiere vigilar su propio equipo o investigar una conexión sospechosa. En Windows se puede instalar o usar como un único ejecutable portable.

> [!NOTE]
> NetAnalyzer es un proyecto independiente. No es un producto oficial de VirusTotal ni está respaldado por esa empresa.

<p align="center">
	<img src="assets/preview.png" alt="Ventana principal de NetAnalyzer" width="840" />
</p>

## ✨ Características ✨

- **Conexiones**: cada socket TCP y UDP con su proceso, PID, IP y puerto, servicio, dominio, estado, ámbito y duración.
- **Hosts / IPs**: destinos más frecuentes, conexiones por minuto y tiempo entre peticiones, con gráfica de barras, histograma e historial de cada host.
- **Procesos**: qué programas usan la red, cuántas conexiones tienen y con cuántos hosts hablan.
- **Actividad**: gráficas en vivo de conexiones nuevas y activas, y registro de aperturas y cierres.
- **Reputación**: marca las IPs que están en listas negras públicas y muestra la organización propietaria, sin API key.
- **VirusTotal** (opcional): comprueba IPs públicas y ejecutables con tu propia API key gratuita. Nunca sube archivos.
- **Quién es cada proceso**: proceso padre y, en Windows, editor que firma el ejecutable y servicios que contiene cada `svchost.exe`.
- **Conexiones periódicas**: señala los hosts a los que se llama a intervalos regulares.
- **Reglas y alertas**: avisa, silencia o guarda filtros propios.
- **Historial** (opcional): guarda en tu equipo un resumen por hora de cada programa y destino.
- **Tráfico** (Windows, como administrador): velocidad y total de cada conexión, programa y host.
- **Contenido** (con Npcap o libpcap): qué envía y recibe cada programa. El HTTP se ve directamente; el HTTPS, con las claves TLS del programa, como en Wireshark.
- **Mira** (Windows): arrástrala hasta una ventana para ver solo las conexiones de ese programa.
- **Ficha del proceso**: línea de comandos, usuario, permisos, CPU, memoria, quién lo lanzó y sus conexiones.
- **Cerrar y bloquear** (Windows, como administrador): corta una conexión o bloquea una IP o un programa en el cortafuegos.
- **Actualizaciones**: avisa si hay una versión nueva en GitHub y la instala cuando se lo pides.
- Filtro por campos, exportación a CSV, aviso en la barra de tareas si aparece algo malicioso y ajustes que se recuerdan entre sesiones.

La interfaz está solo en español.

## 🖥 Requisitos

**Para usarlo**

| Sistema | Estado | Necesita |
|---|---|---|
| Windows 10 u 11 (x64) | Probado | Nada más. Administrador solo para medir el tráfico, cerrar y bloquear |
| Windows 10 (x86) | Probado en un Windows de 64 bits | Igual que x64 |
| Windows 11 (ARM64) | El CI lo compila y pasa los tests; la interfaz no se ha probado | Igual que x64 |
| Linux (x64 y ARM64) | El CI lo compila, pasa los tests y abre la ventana en Ubuntu 22.04; el uso diario no se ha probado | OpenGL 3.0 y `libcurl`. Root para ver los procesos de otros usuarios |
| macOS | El CI lo compila y pasa los tests; no se publica ejecutable | Compilarlo |

**Para compilarlo**

- CMake 3.20 o posterior y un compilador de C++17.
- En Windows, Visual Studio 2022 o posterior con *Desarrollo para el escritorio con C++*.
- Conexión a Internet la primera vez: CMake descarga GLFW, Dear ImGui, ImPlot, SQLite y nlohmann/json, con versión y hash fijos.

## 📦 Guía de instalación ⚙

Descarga el archivo de tu sistema de la [última versión](https://github.com/FranciscoFdez05/NetAnalyzer/releases/latest):

| Sistema | Archivo que termina en |
|---|---|
| Windows, instalador | `win-x64-setup.exe` |
| Windows, portable | `win-x64-portable.exe` |
| Windows en ARM | `win-arm64-…` |
| Windows de 32 bits | `win-x86-…` |
| Linux | `linux-x64.tar.gz` o `linux-arm64.tar.gz` |

### Windows: instalador

Abre el archivo y sigue los pasos. No pide administrador, añade NetAnalyzer al menú Inicio y, si ya lo tenías instalado, lo actualiza conservando los ajustes. Se quita desde *Configuración > Aplicaciones*.

### Windows: portable

Es un único archivo: descárgalo y ábrelo. Los ajustes se guardan en tu perfil de usuario, igual que con el instalador.

Los ejecutables no llevan firma digital, así que Windows SmartScreen puede mostrar una advertencia. Puedes comprobar la descarga con `SHA256SUMS`, que está en la misma página:

```powershell
Get-FileHash .\NetAnalyzer-1.3.0-win-x64-setup.exe
```

### Linux: ejecutable

Necesita OpenGL 3.0 y `libcurl`.

```sh
tar -xzf netanalyzer-1.3.0-linux-x64.tar.gz
./netanalyzer-1.3.0-linux-x64/NetAnalyzer
```

### Actualizar

Pulsa **Actualizaciones** en la barra de estado: busca la última versión, muestra sus novedades y, si quieres, la descarga, la comprueba y la instala. Los ajustes se conservan. El portable se sustituye en su misma carpeta y conserva el nombre de archivo que tenga, aunque incluya la versión antigua.

Las versiones 1.2.0 y anteriores no tienen esta opción: descarga la nueva a mano una vez.

### Windows: compilar

```bat
git clone https://github.com/FranciscoFdez05/NetAnalyzer.git
cd NetAnalyzer
build.bat
build\Release\NetAnalyzer.exe
```

### Linux: compilar

1. Instala las dependencias.

	Debian o Ubuntu:

	```sh
	sudo apt install build-essential cmake libgl-dev libx11-dev libxrandr-dev libxinerama-dev \
	                 libxcursor-dev libxi-dev libwayland-dev libxkbcommon-dev wayland-protocols \
	                 libcurl4-openssl-dev
	```

	Fedora (lista sin comprobar):

	```sh
	sudo dnf install gcc-c++ cmake mesa-libGL-devel libX11-devel libXrandr-devel libXinerama-devel \
	                 libXcursor-devel libXi-devel wayland-devel libxkbcommon-devel wayland-protocols-devel \
	                 libcurl-devel
	```

2. Compila y ejecuta.

	```sh
	git clone https://github.com/FranciscoFdez05/NetAnalyzer.git
	cd NetAnalyzer
	./build.sh
	./build/Release/NetAnalyzer
	```

3. Sin root solo se identifican los procesos de tu usuario. Para verlos todos, elige una opción:

	```sh
	# Como root, conservando tu sesión gráfica
	sudo -E ./build/Release/NetAnalyzer

	# O sin ejecutar la interfaz como root
	sudo setcap cap_sys_ptrace,cap_dac_read_search+ep ./build/Release/NetAnalyzer
	./build/Release/NetAnalyzer
	```

### macOS: compilar

No se publica ejecutable ni se ha probado la interfaz. Para compilarlo: `xcode-select --install`, `brew install cmake`, `./build.sh` y `sudo ./build/Release/NetAnalyzer`.

## 📋 Guía de uso 🕹

### Primeros pasos

1. Abre NetAnalyzer. La pestaña **Conexiones** empieza a llenarse sola: en verde, las nuevas; en rojo, las que se cierran.
2. Escribe en el filtro para quedarte con lo que te interesa, por ejemplo `proc:chrome puerto:443`.
3. En Windows, arrastra la mira de la barra de herramientas hasta la ventana de un programa para ver solo sus conexiones y las de sus procesos hijos.
4. Haz clic derecho sobre una fila para copiar, filtrar, consultar la IP en ipinfo.io, AbuseIPDB o VirusTotal, crear una regla, cerrar la conexión, bloquear o terminar el proceso.
5. En **Hosts / IPs**, selecciona un destino para ver cada cuánto se le llama y qué programas lo hacen.

<p align="center">
	<img src="assets/hosts.png" alt="Pestaña Hosts / IPs con un destino periódico y su histograma de intervalos" width="840" />
</p>

### Colores de las filas

| Color | Significado |
|---|---|
| Verde | Conexión nueva (3 s) |
| Rojo claro | Conexión cerrada (visible unos 4 s) |
| Rojo intenso | IP o ejecutable malicioso |
| Violeta | Cumple una de tus reglas de aviso |
| Naranja | IP o ejecutable sospechoso |

### Atajos

| Atajo | Acción |
|---|---|
| `Ctrl+F` | Ir al filtro |
| `Ctrl+P` | Pausar o reanudar |
| `F5` | Muestrear ahora |
| `Ctrl+S` | Exportar la pestaña actual a CSV |
| `Ctrl+1` … `Ctrl+8` | Cambiar de pestaña |
| `Ctrl+C` | Copiar la conexión seleccionada |

### Filtro

Los términos separados por espacios se combinan y se aplican a todas las pestañas de datos.

| Ejemplo | Muestra |
|---|---|
| `chrome 443` | Filas con ambos textos, en cualquier columna |
| `-svchost` | Todo menos lo que contenga `svchost` |
| `proc:chrome puerto:443` | Solo en ese campo (`pid:` y `puerto:` exigen el valor exacto) |
| `-estado:TIME_WAIT org:google` | Exclusión por campo |
| `ruta:"program files"` | Texto con espacios |
| `ip:=1.2.3.4` | Valor exacto (sin `=` también encuentra `1.2.3.45`) |
| `firma:"sin firmar" ruta:appdata` | Programas sin firma digital en AppData |
| `arbol:1234` | El proceso con ese PID y todos los que ha lanzado |
| `periodico` | Conexiones a intervalos regulares |
| `malicioso` o `sospechoso` | Lo que marcan las listas negras o VirusTotal |

Campos: `proc`, `pid`, `ip`, `puerto`, `host`, `servicio`, `estado`, `org`, `pais`, `ruta`, `proto`, `firma`, `padre` y `arbol`. `proc` también busca en los servicios de `svchost.exe` (`proc:dnscache`).

### Reglas y alertas

Una regla es un filtro con nombre. Se crea en la pestaña **Reglas y alertas**, desde el botón **Filtros** o con el clic derecho sobre una conexión.

| Acción | Efecto |
|---|---|
| Avisar | Avisa una vez por programa y destino, y marca sus filas en violeta |
| Silenciar | Lo que la cumple no avisa ni cuenta como alerta |
| Solo filtro | Queda guardada en el menú **Filtros** |

Las reglas vigilan todas las conexiones, aunque el filtro o la vista las oculten.

<p align="center">
	<img src="assets/rules.png" alt="Pestaña Reglas y alertas con una regla activa y sus avisos" width="840" />
</p>

### Reputación y VirusTotal

**Reputación** descarga siete listas negras públicas al arrancar y cada 6 horas, y compara las IPs en tu equipo. "sin reportes" no garantiza que una IP sea segura: mira también la **Organización**.

Para activar **VirusTotal**:

1. Crea una cuenta gratuita en [virustotal.com](https://www.virustotal.com/gui/join-us) y copia la API key de tu perfil.
2. Pulsa **VirusTotal**, arriba a la derecha, marca la casilla de aceptación y pega la clave.

Una IP o un ejecutable sale en rojo si lo detectan 3 o más motores, y en naranja si lo hacen 1 o 2, o alguno lo considera sospechoso. "desconocido" significa que VirusTotal nunca ha visto el archivo.

### Tráfico, cierre y bloqueo

Solo en Windows y como administrador. Al pulsar **Tráfico** o elegir una de estas acciones sin serlo, NetAnalyzer ofrece reiniciarse con permisos.

- **Tráfico** añade las columnas *Bajada*, *Subida* y *Transferido*. Cuenta desde que empieza a medir, no desde que se abrió la conexión, y no ve el contenido.
- **Cerrar esta conexión** la corta en el acto (solo TCP sobre IPv4). El programa puede volver a conectarse.
- **Bloquear esta IP** o **este programa** crea dos reglas en el cortafuegos de Windows. **Siguen activas aunque cierres o borres NetAnalyzer**: se quitan en la pestaña **Bloqueos**.

### Contenido y HTTPS

1. Instala [Npcap](https://npcap.com/) si no tienes ya Wireshark. En Linux hace falta `libpcap`.
2. En la pestaña **Contenido**, pulsa **Capturar contenido**. Solo se ven bien las conexiones que se abran a partir de ese momento.
3. Elige una conversación, o haz doble clic en una de *Conexiones*. El HTTP y lo demás sin cifrar ya se lee.
4. Para el HTTPS, cierra el navegador, pulsa **Claves TLS...** y ábrelo desde ahí. También puedes indicar un archivo `SSLKEYLOGFILE` o pegar las claves.

<p align="center">
	<img src="assets/content.png" alt="Pestaña Contenido con una petición HTTPS descifrada" width="840" />
</p>

No se descifran HTTP/3 (QUIC) ni los programas que usan el TLS de Windows. Más detalles en la [documentación](DOCUMENTACION.md#contenido-y-claves-tls).

> [!WARNING]
> El contenido puede incluir contraseñas y cookies. Se guarda solo en memoria; ten cuidado con lo que copies, guardes o compartas.

### Ajustes

Se guardan solos en `%APPDATA%\NetAnalyzer.ini` (Windows) o `~/.config/netanalyzer.ini` (Linux).

| Ajuste | Por defecto | Opciones |
|---|---|---|
| Muestreo | 1 s | 0,25, 0,5, 1, 2, 5 o 10 s |
| TCP, UDP, Localhost | Activados | — |
| Solo ESTABLISHED | Desactivado | — |
| Escuchas / UDP sin destino | Desactivado | — |
| Resolver nombres | Activado | — |
| Reputación | Activada | — |
| Tráfico | Activado, si es administrador | — |
| VirusTotal | Desactivado | 4 consultas por minuto y 500 al día, ajustables |
| Guardar historial | Desactivado | Conservar 7, 30 (por defecto), 90 o 365 días |
| Avisar de países nuevos | Activado, si hay historial | — |
| Buscar versiones nuevas | Activado | — |

### Privacidad

- Las listas negras y la firma digital se comprueban en tu equipo.
- **Resolver nombres** envía cada IP remota a tu servidor DNS, y **Reputación** consulta por DNS la organización de cada IP pública a [Team Cymru](https://www.team-cymru.com/ip-asn-mapping).
- **VirusTotal** recibe las IPs públicas y el hash SHA-256 de los ejecutables, solo si lo activas.
- **Buscar versiones nuevas** consulta GitHub al abrir y cada 24 horas. GitHub ve tu IP y la versión que usas; no se envía nada más.
- El historial es un archivo SQLite sin cifrar que no sale de tu equipo. No guarda contenido ni páginas visitadas.
- El **contenido** capturado y las claves TLS no salen de tu equipo. El contenido queda en memoria y solo se escribe si lo guardas; las claves de los programas abiertos desde NetAnalyzer se borran al cerrarlo.
- La API key se guarda sin cifrar en el archivo de ajustes.

### Limitaciones

- **Conexiones muy cortas**: las que nacen y mueren entre dos muestreos no se ven. Baja el muestreo si te importan.
- **UDP**: casi todo (DNS, QUIC, mDNS) usa sockets sin destino fijo. Se ven con *Escuchas / UDP sin destino*, pero sin la IP remota.
- **URLs**: con HTTPS van cifradas; solo se muestra la IP y, si se conoce, el nombre, salvo que descifres el [contenido](#contenido-y-https).
- **Conexiones periódicas**: son un indicio, no una prueba. También lo hacen la telemetría, los actualizadores y el correo.

### Problemas frecuentes

| Problema | Causa y solución |
|---|---|
| Un host aparece sin nombre o con uno de infraestructura (`*.1e100.net`) | El navegador usa su propio DNS cifrado y solo queda el DNS inverso, que muchas IPs no tienen |
| No aparecen *Bajada* y *Subida* | Falta abrirlo como administrador, o ya hay otra ventana de NetAnalyzer midiendo |
| Un bloqueo no hace efecto | El cortafuegos de Windows está desactivado, usas otro, o el programa cambió de carpeta al actualizarse |
| En Linux faltan nombres de procesos | Son de otros usuarios: usa `sudo -E` o `setcap` |
| VirusTotal muestra "en cola" | El plan gratuito permite 4 consultas por minuto; se irán resolviendo |
| No se puede actualizar | Falta permiso para escribir en la carpeta del programa: muévelo a otra o descarga la versión a mano |
| En Linux faltan procesos tras actualizar | Los permisos de `setcap` se pierden al cambiar el ejecutable: vuelve a aplicarlos |

### Documentación

- [Documentación completa](DOCUMENTACION.md)
- [Historial de cambios](CHANGELOG.md)

## 🤝 Contribuciones 🤝

1. Abre una [incidencia](https://github.com/FranciscoFdez05/NetAnalyzer/issues) para comentar errores o cambios grandes.
2. Crea una rama, haz el cambio y añade tests si afecta a `src/core`.
3. Compila sin avisos y pasa los tests:

	```sh
	ctest --test-dir build -C Release --output-on-failure
	```

4. Anota el cambio en *Sin publicar*, dentro de [CHANGELOG.md](CHANGELOG.md), y abre un pull request. El CI compila y prueba en Windows, Linux y macOS.

Para publicar una versión se cambia el número en `CMakeLists.txt` y se sube una etiqueta `vX.Y.Z`: GitHub Actions prepara la release en borrador si todas las compilaciones terminan bien. Los detalles están en la [documentación](DOCUMENTACION.md#publicar-una-versión).

## 📜 Licencia

[MIT](LICENSE).

NetAnalyzer incluye [Dear ImGui](https://github.com/ocornut/imgui), [ImPlot](https://github.com/epezent/implot) y [nlohmann/json](https://github.com/nlohmann/json) (MIT), [GLFW](https://www.glfw.org/) (zlib) y [SQLite](https://www.sqlite.org/) (dominio público). Sus licencias están en [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) y, dentro del programa, en **Licencias**, en la barra de estado. Las listas negras y los servicios externos pertenecen a sus autores y tienen sus propias condiciones. Las marcas citadas son de sus propietarios.

---

<p align="center">Developed with ❤ by <a href="https://github.com/FranciscoFdez05">Francisco</a></p>

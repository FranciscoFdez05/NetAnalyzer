# Changelog

## 1.3.0 — 2026-12-31

### Añadido
- **Actualizaciones** desde GitHub: en la barra de estado se busca la última versión, se leen sus novedades, se descarga y se instala. Sirve para el instalador, el portable y Linux. La descarga se comprueba con `SHA256SUMS`, y no se descarga ni instala nada sin que lo pidas.
- Aviso al abrir el programa y cada 24 horas si hay una versión nueva. Para eso consulta la página de versiones en GitHub. Se puede desactivar en la misma ventana.
- Desde la 1.2.0 o una anterior hay que descargar esta versión a mano; las siguientes ya se pueden instalar desde el programa.

## 1.2.0 — 2026-12-29

### Cambiado
- Doble clic en una conexión abre su contenido en la pestaña nueva *Contenido*, con un resumen de la conexión: versión de TLS, latencia y retransmisiones.
- `Ctrl+8` abre la pestaña *Contenido*, además de los atajos `Ctrl+1` a `Ctrl+7`.

### Añadido
- **Contenido**: pestaña nueva que muestra qué envía y recibe cada programa de tu equipo. El HTTP, el DNS y lo demás sin cifrar se lee directamente, en texto o en hexadecimal. Necesita [Npcap](https://npcap.com/) en Windows o `libpcap` en Linux; no se incluyen, y sin ellos el resto del programa funciona igual. La captura está siempre desactivada al abrir y lo capturado queda en memoria, salvo lo que guardes.
- **HTTPS en claro**, como en Wireshark: con las claves de sesión del programa se descifran TLS 1.2 y 1.3 y se muestran las peticiones y respuestas de HTTP/1.x y HTTP/2. Las claves se obtienen abriendo el programa desde *Claves TLS...*, con un archivo `SSLKEYLOGFILE` o pegándolas. No descifra HTTP/3 (QUIC) ni los programas que usan el TLS de Windows.
- **Ficha del proceso**, con clic derecho: línea de comandos, usuario, permisos, versión, CPU, memoria, hora de inicio, los procesos que lo lanzaron y sus conexiones.
- **Mira para elegir un programa** en Windows: arrástrala desde la barra de herramientas hasta una ventana para ver solo sus conexiones y las de sus procesos hijos.
- Filtro `arbol:PID`: las conexiones de un proceso y de todos los que cuelgan de él.

## 1.1.0 — 2026-12-29

### Cambiado
- Rediseño visual: tema oscuro neutro con un único color de acento, barra de título oscura en Windows, tarjetas con minigráficas e iconos del sistema en los botones.
- Barra de herramientas reorganizada: el filtro tiene un botón para limpiarlo, y las opciones de vista son interruptores agrupados en *Mostrar* y *Análisis*.
- Tablas más legibles: el protocolo es una etiqueta, el estado TCP lleva un punto de color y las filas nuevas, cerradas o maliciosas se marcan con una franja lateral y un tinte más suave.
- En Hosts, las columnas de intervalos pasan al final de la tabla.
- Logo nuevo en el ejecutable, la ventana y la barra de tareas.
- En reposo, la ventana solo se redibuja cuando hay datos o eventos, y como mínimo una vez por segundo.
- La memoria ya no crece sin límite en sesiones largas: se olvidan los hosts y procesos inactivos más antiguos a partir de 5000 y 2000.
- Las gráficas dibujan solo la ventana de tiempo visible y conservan los picos al agrupar muestras.
- La descarga de Windows cambia de nombre: `NetAnalyzer.exe` pasa a ser `NetAnalyzer-1.1.0-win-x64-portable.exe`. Los ajustes de la 1.0.0 se conservan.
- Al compilar desde el código, el ejecutable queda en `build/Release` en lugar de en la raíz del proyecto.
- README rehecho en español e inglés, con capturas, y documentación completa en los dos idiomas.

### Añadido
- Instalador para Windows, `NetAnalyzer-1.1.0-win-x64-setup.exe`: no pide administrador, crea el acceso en el menú Inicio y actualiza la versión instalada. El programa sigue disponible como un único archivo portable.
- Versiones para Windows de 32 bits (x86) y Windows en ARM, y paquetes para Linux x64 y ARM64.
- **Reglas y alertas**: pestaña nueva para avisar cuando una conexión cumple un filtro, silenciar avisos o guardar filtros, con registro de las alertas de la sesión.
- **Conexiones periódicas**: la columna *Regularidad* de Hosts señala los destinos a los que se llama a intervalos regulares. También se pueden buscar con `periodico`.
- **Editor (firma digital)** de cada ejecutable en Windows, comprobado en tu equipo; **proceso padre**, y servicios que contiene cada `svchost.exe`.
- **Tráfico** por conexión, programa y host (KB/s y total) en Windows, como administrador. Un botón reinicia el programa con permisos.
- **Cerrar una conexión** y **bloquear una IP o un programa** en el cortafuegos de Windows, como administrador y con confirmación. Los bloqueos siguen activos al cerrar NetAnalyzer: se ven y se quitan en la pestaña *Bloqueos*.
- **Historial en disco**, desactivado por defecto: resumen por hora de cada programa y destino, con caducidad y aviso cuando un programa habla con un país nuevo.
- **Filtro por campos**: `proc:`, `pid:`, `ip:`, `puerto:`, `host:`, `servicio:`, `estado:`, `org:`, `pais:`, `ruta:`, `proto:`, `firma:` y `padre:`, combinables con texto libre, exclusiones (`-estado:TIME_WAIT`), textos entre comillas y valores exactos (`ip:=1.2.3.4`).
- Aviso de IPs y ejecutables maliciosos en la barra de estado y, si la ventana está en segundo plano, en la barra de tareas.
- Columna *Ruta del ejecutable* en Conexiones y Procesos, sin necesidad de VirusTotal.
- Atajos `Ctrl+1` a `Ctrl+7` para cambiar de pestaña y `Ctrl+C` para copiar la conexión seleccionada.
- *Licencias*, en la barra de estado: muestra la licencia del programa y las de las bibliotecas que incluye.

### Corregido
- La ventana de 1 hora solo mostraba 15 minutos con muestreo de 0,25 s.
- En Windows se perdían los muestreos mientras se arrastraba la ventana.
- Con la reputación desactivada se descargaban igualmente las listas negras al arrancar, y al activarla podían tardar hasta 10 minutos.
- Los nombres y organizaciones que fallaban, por ejemplo sin red, no se volvían a consultar.
- En Windows, los ajustes y las cachés no se guardaban si el nombre de usuario llevaba tildes o eñes.
- Cerrar el programa a medias ya no corrompe los archivos de caché.
- El código vuelve a compilar en macOS. No se publica ejecutable para ese sistema.

## 1.0.0 — 2026-10-18

Primera versión pública.

### Monitorización
- Conexiones TCP/UDP en tiempo real con proceso, PID, origen, destino, servicio, estado y duración,
  leídas de la API nativa de cada sistema (GetExtendedTcpTable en Windows, `/proc/net` en Linux,
  libproc en macOS). Las nuevas se resaltan en verde y las que se cierran, en rojo.
- Pestaña **Hosts / IPs**: ranking de destinos, conexiones por minuto y tiempo entre peticiones
  (medio, último, mínimo y máximo), con gráfica de barras e histograma de intervalos por host.
- Pestaña **Procesos** y pestaña **Actividad** (gráficas en vivo y registro de eventos).
- Nombres de host por DNS inverso y, en Windows, desde la caché DNS del sistema.

### Seguridad
- **Reputación sin API key**: listas negras públicas (abuse.ch Feodo, Spamhaus DROP, IPsum,
  Emerging Threats, CINS Army, blocklist.de, Tor) consultadas en local, y organización/AS de
  cada IP vía Team Cymru.
- **VirusTotal** opcional (API key gratuita del usuario): veredicto de IPs y de ejecutables por
  SHA-256, con cola, límites del plan gratuito y caché en disco. Nunca sube archivos.

### Interfaz
- Interfaz acelerada por GPU (Dear ImGui + ImPlot): menos del 1 % de CPU en reposo.
- Filtro global, ordenación por cualquier columna, menú contextual (copiar, filtrar, AbuseIPDB,
  VirusTotal, terminar proceso), exportación a CSV y ajustes persistentes.

### Calidad
- Compila sin avisos con `/W4` (MSVC) y `-Wall -Wextra`.
- 136 comprobaciones automáticas (`ctest`): direcciones IP, tracker de conexiones, SHA-256 con los
  vectores oficiales FIPS 180-4, análisis de listas negras, veredictos y el recolector real del SO.

### Estado por plataforma
- **Windows 10/11**: probado.
- **Linux y macOS**: el código está escrito contra sus APIs nativas, pero esta versión no se ha
  compilado ni probado todavía en esos sistemas.

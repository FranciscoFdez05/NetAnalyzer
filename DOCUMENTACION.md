# Documentación de NetAnalyzer

[English](DOCUMENTATION.en.md) · [Volver al README](README.md)

Detalle técnico de NetAnalyzer: cómo está hecho, cómo funciona cada parte y cómo se configura, compila y publica. Para instalarlo y empezar a usarlo, basta con el [README](README.md).

- [Arquitectura](#arquitectura)
- [Estructura de carpetas](#estructura-de-carpetas)
- [Captura de conexiones](#captura-de-conexiones)
- [Resolución de nombres](#resolución-de-nombres)
- [Filtro](#filtro)
- [Reglas y alertas](#reglas-y-alertas)
- [Procesos](#procesos)
- [Conexiones periódicas](#conexiones-periódicas)
- [Reputación](#reputación)
- [VirusTotal](#virustotal)
- [Tráfico](#tráfico)
- [Contenido y claves TLS](#contenido-y-claves-tls)
- [Cerrar y bloquear](#cerrar-y-bloquear)
- [Historial](#historial)
- [Actualizaciones](#actualizaciones)
- [Configuración](#configuración)
- [Archivos y formatos](#archivos-y-formatos)
- [Compilación](#compilación)
- [Pruebas](#pruebas)
- [Publicar una versión](#publicar-una-versión)

## Arquitectura

El código se divide en tres capas:

| Capa | Contenido | Depende de |
|---|---|---|
| `src/app` | Interfaz gráfica con Dear ImGui e ImPlot | `core`, GLFW, OpenGL |
| `src/core` | Lógica sin interfaz, en la biblioteca `netanalyzer_core` | `platform`, SQLite, nlohmann/json |
| `src/platform` | Lo específico de cada sistema operativo | API de cada sistema |

`core` no depende de `app`, y los tests solo enlazan con `core`. Los includes son relativos a `src/` (`#include "core/tracker.h"`), así se ve de qué capa viene cada cabecera.

### Hilos

La interfaz es la dueña de los datos (`Tracker`) y nunca espera a la red ni al disco. El trabajo lento va en otros hilos, que dejan su resultado y avisan con un contador de generación:

| Hilo | Tarea |
|---|---|
| `CollectorThread` | Consulta los sockets del sistema en cada muestreo |
| `Resolver` | DNS inverso y, en Windows, lectura de la caché DNS |
| `Reputation` | Uno descarga las listas negras; otro consulta la organización de cada IP |
| `VirusTotal` | Hash de ejecutables y consultas a la API |
| `ProcInfo` | Uno obtiene proceso padre y servicios; otro, firmas digitales |
| `History` | Lectura y escritura de la base de datos |
| `Blocker` | Operaciones con el cortafuegos |
| `TrafficMonitor` | Recepción de eventos de red de Windows |
| `Capture` | Un lector por interfaz de red y otro que busca interfaces nuevas |
| `Inspector` | Descifra TLS y separa el HTTP de lo capturado |
| `Updater` | Uno por operación: consulta la última versión o la descarga |

### Dibujo

Tras una interacción se dibuja a unos 60 fps. En reposo solo se redibuja cuando hay datos o eventos, y como mínimo una vez por segundo. Con la ventana minimizada no se dibuja, pero las estadísticas, las reglas y las alertas siguen funcionando.

## Estructura de carpetas

```text
NetAnalyzer/
├── .github/workflows/build.yml   CI: compila, prueba y prepara la release
├── assets/                       Capturas del README
├── cmake/                        Dependencias y avisos del compilador
├── installer/                    Instalador y portable de Windows
├── resources/                    Logo, icono y recurso de versión de Windows
├── src/
│   ├── app/                      Interfaz gráfica
│   ├── core/                     Lógica independiente de la interfaz
│   └── platform/                 Código de cada sistema operativo
├── tests/tests.cpp               Tests automáticos
├── tools/make_logo.py            Genera el logo y el icono
├── CMakeLists.txt                Configuración principal y versión
└── build.bat / build.sh          Compilación en un paso
```

| Archivo | Contenido |
|---|---|
| `app/main.cpp` | Ventana, tema, fuentes y bucle de dibujo |
| `app/app.cpp` | Tablas, gráficas, menús, diálogos, ajustes y exportación a CSV |
| `app/content.cpp` | Contenido, claves TLS y ficha de proceso |
| `app/ui.cpp` | Colores y widgets comunes |
| `app/picker.cpp` | Mira para elegir un programa por su ventana (Windows) |
| `core/collector.cpp` | Hilo de muestreo e interfaz común de los recolectores |
| `core/tracker.cpp` | Convierte los muestreos en eventos y estadísticas por host y proceso |
| `core/filter.cpp` | Filtro: texto libre, campos y exclusiones |
| `core/rules.cpp` | Reglas del usuario |
| `core/beacon.cpp` | Detección de conexiones periódicas |
| `core/resolver.cpp` | De IP a nombre |
| `core/reputation.cpp` | Listas negras y organización de cada IP |
| `core/virustotal.cpp` | Cliente de VirusTotal: cola, límites y caché |
| `core/procinfo.cpp` | Firma, servicios y proceso padre |
| `core/history.cpp` | Historial en SQLite |
| `core/traffic.cpp` | Interpretación de los eventos de tráfico |
| `core/capture.cpp` | Captura de paquetes con Npcap o libpcap |
| `core/flow.cpp` | Interpretación de paquetes y reensamblado TCP |
| `core/tls.cpp`, `core/crypto.cpp` | Claves de sesión y descifrado de TLS |
| `core/httpview.cpp`, `core/inflate.cpp` | HTTP/1.x, HTTP/2 y descompresión |
| `core/inspector.cpp` | Análisis del contenido en segundo plano |
| `core/netcontrol.cpp` | Cierre de conexiones y bloqueos: comprobaciones y cola |
| `core/updater.cpp` | Búsqueda y descarga de versiones nuevas |
| `core/http.cpp` | HTTPS mínimo: WinHTTP en Windows, libcurl en el resto |
| `core/sha256.cpp` | SHA-256: BCrypt en Windows, portable en el resto |
| `core/common.cpp` | Tipos comunes (`Conn`, `IpAddr`) y formato de textos |
| `platform/collector_{win,linux,macos}.cpp` | Lectura de sockets y utilidades del sistema |
| `platform/procinfo_{win,linux,macos}.cpp` | Datos de procesos |
| `platform/traffic_{win,none}.cpp` | Medición de tráfico |
| `platform/netcontrol_{win,none}.cpp` | Cierre y cortafuegos |
| `platform/updater_{win,unix}.cpp` | Instalación de la versión nueva |

## Captura de conexiones

NetAnalyzer usa la API que hay detrás de los comandos habituales, sin ejecutarlos. Un muestreo tarda pocos milisegundos; la barra de estado muestra el tiempo del último.

| Sistema | API | Equivale a |
|---|---|---|
| Windows | `GetExtendedTcpTable` y `GetExtendedUdpTable` | `Get-NetTCPConnection` |
| Linux | `/proc/net/{tcp,tcp6,udp,udp6}` y `/proc/<pid>/fd` | `sudo netstat -tunap` |
| macOS | `libproc` (`proc_pidfdinfo`) | `sudo lsof -i -P -n` |

Windows muestra todas las conexiones con su PID sin ser administrador. En Linux y macOS, sin root solo se identifican los procesos del propio usuario.

### Aperturas, cierres e intervalos

Cada muestreo se compara con el anterior: los sockets nuevos son **aperturas** y los que faltan, **cierres**. El **tiempo entre peticiones** de un host es el que pasa entre una apertura y la siguiente hacia esa IP.

- La precisión es la del muestreo. Lo que nace y muere entre dos muestreos no se ve.
- Las aperturas detectadas en el mismo muestreo cuentan como *simultáneas* y no generan intervalo.
- Las conexiones que ya existían al arrancar llevan `>=` en la duración, porque la real se desconoce.
- El PID 0 de Windows corresponde a sockets en `TIME_WAIT` sin dueño. Si se conocía el proceso original, se conserva.

### Límites de memoria

| Dato | Máximo |
|---|---|
| Hosts | 5000; se olvidan los inactivos más antiguos |
| Procesos | 2000; igual |
| Eventos | 5000 en total y 400 por host |
| Eventos visibles en *Actividad* | 3000 |
| Gráficas | 1 hora |
| Alertas de la sesión | 500 |

## Resolución de nombres

1. En Windows se lee cada 10 s la caché DNS del sistema, que da el dominio que se pidió de verdad. No genera tráfico.
2. Si no está ahí, y siempre en Linux y macOS, se usa el DNS inverso (PTR). Si falla, se reintenta a los 10 minutos.

Muchos navegadores usan su propio resolvedor o DNS cifrado (DoH) y no rellenan la caché de Windows. Además, muchas IPs no tienen PTR o devuelven un nombre de infraestructura (`*.1e100.net`, `*.amazonaws.com`). Cuando no hay nombre, *Conexiones* muestra la organización entre paréntesis.

## Filtro

| Sintaxis | Efecto |
|---|---|
| `texto` | Busca en cualquier columna, sin distinguir mayúsculas |
| `-texto` | Excluye |
| `"con espacios"` | Término literal |
| `campo:valor` | Solo en ese campo |
| `campo:=valor` | Valor exacto |

Todos los términos deben cumplirse. `pid`, `arbol` y `puerto` siempre exigen el valor exacto.

| Campo | Alias | Contenido |
|---|---|---|
| `proc` | `proceso` | Proceso y servicios de `svchost.exe` |
| `pid` | — | Identificador del proceso |
| `ip` | — | IP local o remota |
| `puerto` | `port` | Puerto local o remoto |
| `host` | `dominio` | Nombre del host |
| `servicio` | `service` | `https`, `dns`, `quic`... |
| `estado` | `state` | Estado TCP |
| `org` | — | Organización propietaria de la IP |
| `pais` | `país`, `country` | Código de país |
| `ruta` | `path` | Ruta del ejecutable |
| `proto` | — | `tcp` o `udp` |
| `firma` | `editor` | Editor, `sin firmar` o `firma no válida` |
| `padre` | `parent` | Proceso padre |
| `arbol` | `árbol`, `tree` | PID del proceso o de cualquiera de sus antepasados |

También funcionan como texto libre `periodico`, `malicioso`, `sospechoso`, el nombre de una lista negra y el ámbito (`pública`, `privada`, `loopback`).

Cada pestaña filtra por los datos que tiene. *Hosts / IPs*, por ejemplo, no conoce la ruta ni la firma, y un filtro por esos campos la deja vacía.

En Windows, al arrastrar la mira de la barra de herramientas hasta una ventana se aplica `arbol:` con el PID de su programa. Incluye los procesos hijos porque muchos programas, como los navegadores, abren desde ellos sus conexiones. Con el Explorador se usa `pid:`, ya que de él cuelga casi todo lo que abre el usuario. Con `arbol:` activo, *Hosts / IPs* e *Historial* salen vacías.

## Reglas y alertas

Una regla une un filtro, un nombre y una acción: **Avisar**, **Silenciar** o **Solo filtro**.

- Hay un aviso por cada regla, programa y destino. Las conexiones repetidas no vuelven a avisar.
- Se vigilan todas las conexiones, aunque la vista o el filtro las oculten.
- Una regla que excluye por un dato que tarda en llegar (`-org:microsoft`) espera hasta 10 s a tenerlo. Si la conexión se cierra antes, decide con lo que haya.
- Una IP maliciosa solo se silencia si la regla cubre todos los programas y puertos que la usan. Aun silenciada, su fila sigue en rojo.
- Una regla con el filtro vacío no se puede guardar, porque se aplicaría a todo.

Además de las reglas, avisan las IPs y los ejecutables maliciosos, y los países nuevos si el historial está activo. Si la ventana no tiene el foco, el aviso también parpadea en la barra de tareas.

El registro de alertas dura lo que la sesión y se puede exportar a CSV. Las reglas se guardan en los ajustes.

## Procesos

Todo se obtiene en el equipo, sin administrador y sin usar la red.

- **Editor (firma)**, solo en Windows: quién firma el ejecutable, incluidas las firmas por catálogo de los archivos del sistema. "sin firmar" es habitual en software libre. "firma no válida" indica que el archivo se modificó o que Windows no confía en el certificado. No se consulta si el certificado fue revocado, porque exigiría conectarse a Internet.
- **Proceso padre**: quién lo lanzó. "(terminado)" significa que ese proceso ya no existe.
- **Servicios**, solo en Windows: los que contiene cada `svchost.exe` (`Dnscache`, `BITS`...).

La **ficha del proceso** (clic derecho) reúne además línea de comandos, usuario, permisos, versión, CPU, memoria, hilos, hora de inicio, toda la cadena de procesos que lo lanzó y sus conexiones. De los procesos protegidos o de otro usuario puede faltar algún dato.

## Conexiones periódicas

La columna **Regularidad** indica de 0 a 100 cuánto se parecen los intervalos entre conexiones a una misma IP. A partir de 80 se considera periódico y se muestra también el periodo, por ejemplo `60.0 s · 97 %`.

- Se comparan los intervalos con su mediana, así una pausa suelta no arruina el resultado.
- Hacen falta al menos 7 conexiones nuevas. Se usan las 64 últimas.
- El periodo mínimo detectable es de 5 s o 5 veces el muestreo, lo que sea mayor.
- Se mira la IP, no el proceso, y no se analiza localhost.
- No detecta a quien mantiene una sola conexión abierta ni a quien cambia de IP en cada contacto.

Es un comportamiento típico del malware que consulta a su servidor de control, pero también de la telemetría, los actualizadores y el correo. Por eso no cuenta como alerta. Para que avise, crea una regla como `periodico firma:"sin firmar"`.

## Reputación

Las listas se descargan al arrancar y cada 6 horas, y se consultan en local:

| Lista | Contenido | Resultado |
|---|---|---|
| [Feodo Tracker](https://feodotracker.abuse.ch/) (abuse.ch) | Servidores de control de botnets | malicioso |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) (IPv4 e IPv6) | Redes secuestradas o de ciberdelincuentes | malicioso |
| [IPsum](https://github.com/stamparm/ipsum) nivel 3 | IPs presentes en 3 o más listas negras | malicioso |
| [Emerging Threats](https://rules.emergingthreats.net/) | Equipos comprometidos | sospechoso |
| [CINS Army](https://cinsscore.com/) | Atacantes y escáneres | sospechoso |
| [blocklist.de](https://www.blocklist.de/) | Atacantes y escáneres | sospechoso |
| [Tor](https://check.torproject.org/torbulkexitlist) | Nodos de salida de Tor | Tor |

La organización, el sistema autónomo y el país se piden por DNS a [Team Cymru](https://www.team-cymru.com/ip-asn-mapping). Esa consulta, como el DNS inverso, sí envía la IP. El país es el de registro de la red, no siempre el del servidor. Solo se comprueban IPs públicas.

## VirusTotal

Usa la API v3 con la clave del usuario. Está desactivado por defecto.

- **IPs públicas**: veredicto, organización y país.
- **Ejecutables con conexiones**: se calcula su SHA-256 y se consulta el informe. Nunca se sube el archivo.

| Resultado | Condición |
|---|---|
| malicioso (rojo) | 3 o más motores lo marcan como malicioso |
| sospechoso (naranja) | 1 o 2 lo marcan como malicioso, o alguno como sospechoso |
| limpio (verde) | Ninguno |
| desconocido | VirusTotal nunca ha visto el archivo |
| sin acceso | No se pudo leer el ejecutable |

La celda muestra `detecciones/motores`, por ejemplo `0/72`.

- **Límites**: 4 consultas por minuto y 500 al día, los del plan gratuito. Se pueden cambiar en la misma ventana.
- **Caché**: 24 h para IPs y 7 días para ejecutables. **Vaciar caché** la borra.
- **Errores**: ante un 429 se espera un minuto; si la clave se rechaza (401 o 403), se detiene hasta que se cambie; el resto se reintenta a los 10 minutos.

## Tráfico

Solo en Windows y como administrador. Los datos salen de una sesión ETW del proveedor `Microsoft-Windows-Kernel-Network`, sin instalar controladores y sin ver el contenido.

- Se cuenta desde que se empieza a medir, no desde que se abrió la conexión.
- La velocidad se suaviza con una media de unos 2 s.
- El tráfico UDP se suma al programa y a su socket. Al host solo se suma si hay o hubo una conexión TCP con él, y no queda en el historial, porque esos sockets no tienen destino fijo.
- El total de la barra de estado no incluye localhost.
- Solo puede medir una ventana de NetAnalyzer a la vez.

## Contenido y claves TLS

La pestaña **Contenido** muestra lo que envía y recibe cada programa de este equipo. Usa [Npcap](https://npcap.com/) en Windows y `libpcap` en Linux y macOS; no se incluyen, se carga la que esté instalada. Sin ella, el resto del programa funciona igual.

- La captura está siempre desactivada al abrir el programa. Lo capturado queda solo en memoria, salvo lo que se guarde a mano.
- No activa el modo promiscuo: no se ve el tráfico de otros equipos.
- Npcap permite capturar sin administrador, salvo que se instalara con acceso restringido. En Linux y macOS suele hacer falta root.
- Lo que no va cifrado (HTTP, DNS...) se ve directamente.

### Descifrar TLS

Hacen falta las claves de cada sesión, que solo conoce el programa que se conecta. Se admite el formato de `SSLKEYLOGFILE`, el mismo de Wireshark:

1. **Abrir un programa registrando sus claves**, desde *Claves TLS...* o con clic derecho sobre un proceso. Un navegador tiene que estar cerrado del todo antes.
2. **Usar un archivo de claves** que ya escriba otro programa. Si existe la variable `SSLKEYLOGFILE`, se usa sola.
3. **Pegar claves**, una por línea.

La captura tiene que estar en marcha cuando se abre la conexión, porque hace falta su negociación inicial. Las claves pueden añadirse después.

| Se descifra | No se descifra |
|---|---|
| TLS 1.2 y 1.3 con AES-GCM, ChaCha20-Poly1305 y AES-CBC | TLS 1.1 y anteriores, y otros cifrados |
| HTTP/1.x y HTTP/2, con cuerpos gzip y deflate | HTTP/3 (QUIC), SSH y cuerpos br o zstd |
| Programas que admiten `SSLKEYLOGFILE`: Chrome, Firefox, curl con OpenSSL... | Programas que usan el TLS de Windows (Schannel) |

La clave privada de un servidor no sirve: con el intercambio de claves actual no permite descifrar lo capturado.

Un registro solo se muestra si su autenticación es correcta: con una clave equivocada se ve un aviso, no datos sin sentido.

### Límites

Se guardan hasta 4 MB por sentido de cada conversación, 256 MB en total y 5000 conversaciones; después se olvidan las más antiguas. De QUIC se guardan 64 KB. Los fragmentos IP no se recomponen. Una conexión más corta que el muestreo puede aparecer sin proceso.

## Cerrar y bloquear

Solo en Windows y como administrador. Siempre se pide confirmación.

- **Cerrar una conexión** usa `SetTcpEntry`, que solo admite TCP sobre IPv4.
- **Bloquear** una IP o un programa crea dos reglas en el cortafuegos de Windows, una de entrada y otra de salida, en todos los perfiles y dentro del grupo `NetAnalyzer`. Si una falla, no se deja la otra.
- La pestaña **Bloqueos** muestra y quita solo las reglas de ese grupo. También se ven en *Windows Defender Firewall con seguridad avanzada*.
- No se pueden bloquear `svchost.exe`, `services.exe`, `lsass.exe`, `wininit.exe`, `winlogon.exe` ni `csrss.exe`, porque dejarían al equipo sin red. Tampoco localhost ni direcciones que no sean de otro equipo.
- El bloqueo de un programa va por ruta: si una actualización lo cambia de carpeta, deja de aplicarse.
- Si el cortafuegos de Windows está desactivado o usas otro, el bloqueo puede no tener efecto. Si lo gestiona una organización, NetAnalyzer lo indica y no crea la regla.

**Terminar proceso** funciona en todos los sistemas, siempre que tengas permiso sobre ese proceso.

## Historial

Está desactivado por defecto porque guarda a qué se conecta el equipo.

- Se guarda un resumen por hora, programa y destino, no cada conexión. Localhost no se anota.
- Solo se anota mientras NetAnalyzer está abierto, aunque esté minimizado.
- Caduca a los 30 días (o 7, 90 o 365). **Vaciar...** lo borra en el momento, y lo borrado se sobrescribe dentro del archivo.
- Al desactivarlo, lo guardado se puede seguir consultando hasta que caduque.
- La pestaña muestra como máximo 20 000 destinos, los más recientes.
- **Avisar de países nuevos** avisa la primera vez que un programa habla con un país. Empieza un día después de ver el programa por primera vez y solo recuerda lo que siga en el historial.

## Actualizaciones

**Actualizaciones**, en la barra de estado, consulta `releases/latest` en la API de GitHub, que no devuelve borradores ni versiones preliminares. Si la versión es mayor que la instalada, ofrece el archivo que corresponde a este equipo y a su arquitectura:

| Cómo está puesto | Archivo | Qué hace al instalar |
|---|---|---|
| Con el instalador de Windows | `setup.exe` | Lo ejecuta sin preguntas en la misma carpeta y vuelve a abrir el programa |
| Portable de Windows | `portable.exe` | Cambia el `.exe` por el nuevo, con el mismo nombre, y lo abre |
| Linux | `tar.gz` | Extrae el ejecutable con `tar`, lo sustituye y lo abre |
| macOS | — | Solo avisa; no se publica ejecutable |

- Se considera instalado si la carpeta del programa es la que anotó el instalador en el registro de Windows.
- Descargar e instalar son dos pasos, y los dos los inicia el usuario. Lo automático es solo la búsqueda: al abrir y cada 24 horas.
- El archivo se compara con `SHA256SUMS` al descargarlo y otra vez al instalarlo. Eso detecta descargas dañadas, pero no sustituye a una firma: el hash viene de la misma release, así que la confianza está en GitHub y en HTTPS.
- La descarga va a `%TEMP%\NetAnalyzer-update` o, en el portable y en Linux, a `<ejecutable>.update`, junto al programa. Se borra al abrir la versión nueva.
- Si no se puede sustituir el ejecutable, se conserva el actual.
- En Linux solo se cambia el ejecutable, y se pierden los permisos dados con `setcap`.
- Si NetAnalyzer se ejecuta como administrador, la versión nueva también se abre así.

## Configuración

Los ajustes se cambian desde la interfaz y se guardan solos:

| Sistema | Archivo |
|---|---|
| Windows | `%APPDATA%\NetAnalyzer.ini` |
| Linux | `$XDG_CONFIG_HOME/netanalyzer.ini` o `~/.config/netanalyzer.ini` |
| macOS | `~/Library/Preferences/netanalyzer.ini` |

Es un `.ini` de Dear ImGui. Las tablas guardan ahí sus columnas, y NetAnalyzer usa la sección `[NetAnalyzer][Settings]`:

| Clave | Por defecto | Significado |
|---|---|---|
| `Interval` | `1.00` | Segundos entre muestreos (de 0.25 a 10) |
| `Tcp`, `Udp` | `1` | Mostrar cada protocolo |
| `OnlyEstablished` | `0` | Solo conexiones TCP establecidas |
| `Listening` | `0` | Escuchas y UDP sin destino |
| `Localhost` | `1` | Conexiones con el propio equipo |
| `Dns` | `1` | Resolver nombres |
| `HostsOnlyActive` | `0` | En *Hosts*, solo los activos |
| `GroupByDomain` | `0` | Agrupar la gráfica de barras por dominio |
| `ProcsOnlyActive` | `1` | En *Procesos*, solo los que tienen conexiones |
| `Span` | `1` | Ventana de *Actividad*: 0 = 1 min, 1 = 5 min, 2 = 15 min, 3 = 1 hora |
| `Reputation` | `1` | Listas negras y organización |
| `VtEnabled` | `0` | VirusTotal |
| `VtPerMinute`, `VtPerDay` | `4`, `500` | Límites de consultas |
| `VtKey` | vacío | API key, sin cifrar |
| `Traffic` | `1` | Medir el tráfico si se es administrador |
| `History` | `0` | Guardar el historial |
| `HistoryDays` | `30` | Días que se conserva (de 1 a 3650) |
| `NewCountry` | `1` | Avisar de países nuevos |
| `HistoryRange` | `0` | Periodo mostrado: 0 = 24 horas, 1 = 7 días, 2 = 30 días, 3 = todo |
| `UpdateCheck` | `1` | Buscar versiones nuevas al abrir y cada 24 horas |
| `KeyLogFile` | vacío | Archivo de claves TLS elegido por el usuario |
| `Rule` | — | Una línea por regla |

Edítalo con NetAnalyzer cerrado: al salir lo vuelve a escribir.

### Línea de comandos

| Opción | Efecto |
|---|---|
| `--tab=N` | Abre en una pestaña: 0 Conexiones, 1 Hosts / IPs, 2 Procesos, 3 Actividad, 4 Reglas y alertas, 5 Historial, 6 Bloqueos (solo Windows), 7 Contenido |
| `--updated` | Uso interno: lo pasa el actualizador al abrir la versión recién instalada |

## Archivos y formatos

Todos menos los CSV están en la carpeta de ajustes. Las dos cachés se escriben en un temporal que luego se renombra, para no corromperlas si el programa se cierra a medias.

| Archivo | Contenido |
|---|---|
| `NetAnalyzer.ini` / `netanalyzer.ini` | Ajustes, reglas y API key |
| `netanalyzer_listas.txt` | Listas negras descargadas |
| `netanalyzer_virustotal.tsv` | Caché y consumo diario de VirusTotal |
| `netanalyzer_historial.db` | Historial (SQLite, modo WAL) |
| `netanalyzer_claves.log` | Claves TLS de los programas abiertos desde NetAnalyzer. Se borra al cerrarlo |
| `netanalyzer_<pestaña>_<fecha>.csv` | Exportaciones, en la carpeta desde la que se ejecuta |

### Reglas

`Rule=acción|activa|nombre<TAB>filtro`, donde la acción es 0 (solo filtro), 1 (avisar) o 2 (silenciar):

```text
Rule=1|1|Escritorio remoto	puerto:3389
```

### CSV

UTF-8 con BOM, separado por comas. Exporta la pestaña actual con el filtro aplicado; en *Reglas y alertas*, el registro de alertas completo.

### Listas negras

Cada lista empieza con `#list<TAB>id<TAB>fecha`, seguida de una IP o red por línea.

### Caché de VirusTotal

Campos separados por tabuladores:

- Resultado: `clave`, `found` o `unknown`, fecha, maliciosos, sospechosos, inofensivos, sin detección, propietario y país. La clave es `ip:<ip>` o `file:<sha256>`.
- `#quota`: día y consultas usadas.
- `#hash`: `ruta|tamaño|fecha` y SHA-256, para no volver a leer los ejecutables.

### Base de datos del historial

Una tabla, `visits`, con clave primaria `(hour, proc, path, ip, port, proto)`:

| Columna | Contenido |
|---|---|
| `hour` | Horas desde 1970 |
| `proc`, `path` | Proceso y ruta |
| `ip`, `port`, `proto` | Destino; `proto` es 0 (TCP) o 1 (UDP) |
| `host`, `org`, `country` | Nombre, organización y país |
| `first`, `last` | Primera y última vez, en segundos desde 1970 |
| `count` | Conexiones abiertas |
| `bytes_in`, `bytes_out` | Bytes, si se medía el tráfico |

## Compilación

Los requisitos y los comandos de cada sistema están en el [README](README.md#-guía-de-instalación-). `build.bat` y `build.sh` equivalen a:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
```

El ejecutable queda en `build/Release`. En Windows incluye el runtime de C++, así que no necesita Visual C++ Redistributable.

| Opción de CMake | Por defecto | Efecto |
|---|---|---|
| `NETANALYZER_TESTS` | `ON` | Compilar los tests |
| `NETANALYZER_WARNINGS_AS_ERRORS` | `OFF` | Tratar los avisos como errores |

| Dependencia | Versión | Uso |
|---|---|---|
| GLFW | 3.4 | Ventana y entrada |
| Dear ImGui | 1.90.9 | Interfaz |
| ImPlot | 0.16 | Gráficas |
| SQLite | 3.55.0 | Historial |
| nlohmann/json | 3.11.3 | Respuestas de VirusTotal |

En Linux y macOS también se enlaza con la libcurl del sistema.

### Logo

`python tools/make_logo.py` genera `resources/logo.png` y `resources/netanalyzer.ico`; requiere Pillow. En Linux el icono de la ventana se dibuja por código en `src/app/main.cpp`: si cambias el diseño, cámbialo en los dos sitios.

## Pruebas

```sh
ctest --test-dir build -C Release --output-on-failure
```

Son unas 670 comprobaciones en Windows, sin dependencias ni red. Cubren direcciones, SHA-256, tracker, filtro, reglas, periodicidad, procesos, historial, tráfico, contenido, descifrado de TLS, HTTP, bloqueos, listas negras, veredictos, actualizaciones y el recolector real del sistema. No crean reglas en el cortafuegos ni prueban la interfaz.

Las muestras de TLS de `tests/tls_fixtures.h` se generan con `tests/make_tls_fixtures.py`, y no hace falta repetirlo para compilar.

El CI (`.github/workflows/build.yml`) compila y prueba en cada push a `main` y en cada pull request:

| Trabajo | Sistema | Paquete |
|---|---|---|
| Windows x64 | `windows-latest` | `win-x64-setup.exe`, `win-x64-portable.exe` |
| Windows x86 | `windows-latest` | `win-x86-setup.exe`, `win-x86-portable.exe` |
| Windows ARM64 | `windows-11-arm` | `win-arm64-setup.exe`, `win-arm64-portable.exe` |
| Linux x64 | `ubuntu-22.04` | `linux-x64.tar.gz` |
| Linux ARM64 | `ubuntu-22.04-arm` | `linux-arm64.tar.gz` |
| macOS (universal) | `macos-15-intel` | — |

En Windows también instala y desinstala el resultado; en Linux abre la aplicación desde el paquete, en una pantalla virtual. En macOS solo compila y prueba.

### Empaquetado en Windows

`installer/package.ps1` copia el portable, genera el instalador con [Inno Setup](https://jrsoftware.org/isinfo.php) 6 (`installer/netanalyzer.iss`) y comprueba la arquitectura y los metadatos:

```powershell
installer\package.ps1 -Arch x64 -Exe build\Release\NetAnalyzer.exe -Iscc "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
```

El `AppId` del instalador no debe cambiar nunca: es lo que hace que cada versión actualice la anterior.

## Publicar una versión

1. Cambia la versión en `project(NetAnalyzer VERSION X.Y.Z ...)`, en `CMakeLists.txt`. De ahí salen el título, la barra de estado y las propiedades del `.exe`.
2. En `CHANGELOG.md`, convierte *Sin publicar* en `X.Y.Z — AAAA-MM-DD`.
3. Actualiza la insignia de versión y los nombres de archivo en `README.md` y `README.en.md`.
4. Sube una etiqueta que empiece por `v`:

	```sh
	git tag vX.Y.Z
	git push origin vX.Y.Z
	```

Si todas las compilaciones terminan bien, GitHub Actions crea la release **en borrador** con todos los archivos y `SHA256SUMS`. La descripción sale del apartado de esa versión en `CHANGELOG.md` y de `.github/release-install.md`. Compruébala y publícala a mano. Una etiqueta sin `v`, como `1.0.0`, no lanza el proceso.

Los ejecutables no están firmados.

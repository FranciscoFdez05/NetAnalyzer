# ---- núcleo (todo menos la interfaz): lo usan la aplicación y los tests
add_library(netanalyzer_core STATIC
  core/beacon.cpp
  core/capture.cpp
  core/collector.cpp
  core/common.cpp
  core/crypto.cpp
  core/filter.cpp
  core/flow.cpp
  core/history.cpp
  core/http.cpp
  core/httpview.cpp
  core/inflate.cpp
  core/inspector.cpp
  core/netcontrol.cpp
  core/procinfo.cpp
  core/reputation.cpp
  core/resolver.cpp
  core/rules.cpp
  core/sha256.cpp
  core/tls.cpp
  core/tracker.cpp
  core/traffic.cpp
  core/updater.cpp
  core/virustotal.cpp)

# Recolector de sockets específico de cada SO.
if(WIN32)
  target_sources(netanalyzer_core PRIVATE platform/collector_win.cpp platform/procinfo_win.cpp
                                          platform/traffic_win.cpp platform/netcontrol_win.cpp
                                          platform/updater_win.cpp)
elseif(APPLE)
  target_sources(netanalyzer_core PRIVATE platform/collector_macos.cpp platform/procinfo_macos.cpp
                                          platform/traffic_none.cpp platform/netcontrol_none.cpp
                                          platform/updater_unix.cpp)
else()
  target_sources(netanalyzer_core PRIVATE platform/collector_linux.cpp platform/procinfo_linux.cpp
                                          platform/traffic_none.cpp platform/netcontrol_none.cpp
                                          platform/updater_unix.cpp)
endif()

# Los includes se escriben relativos a src/: #include "core/common.h"
target_include_directories(netanalyzer_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(netanalyzer_core PUBLIC NETANALYZER_VERSION="${PROJECT_VERSION}")
target_link_libraries(netanalyzer_core PUBLIC Threads::Threads PRIVATE nlohmann_json sqlite3)
if(WIN32)
  target_link_libraries(netanalyzer_core PUBLIC iphlpapi ws2_32 dnsapi shell32 winhttp bcrypt
                                                advapi32 crypt32 wintrust ole32 oleaut32
                                                userenv version)
  target_compile_definitions(netanalyzer_core PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00
                                                     _CRT_SECURE_NO_WARNINGS)
else()
  find_package(CURL REQUIRED)  # HTTPS para VirusTotal y listas (Linux: libcurl4-openssl-dev / libcurl-devel)
  target_link_libraries(netanalyzer_core PUBLIC CURL::libcurl resolv ${CMAKE_DL_LIBS})  # resolv: consultas DNS TXT (Team Cymru)
endif()
netanalyzer_set_warnings(netanalyzer_core)

# ---- aplicación
add_executable(NetAnalyzer WIN32 app/main.cpp app/app.cpp app/content.cpp app/picker.cpp app/ui.cpp)
if(WIN32)
  configure_file(${PROJECT_SOURCE_DIR}/resources/netanalyzer.rc.in ${CMAKE_CURRENT_BINARY_DIR}/netanalyzer.rc @ONLY)
  target_sources(NetAnalyzer PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/netanalyzer.rc)
  target_link_libraries(NetAnalyzer PRIVATE dwmapi)  # barra de título oscura
endif()
# Licencias dentro del ejecutable: se leen en la ventana "Licencias".
file(READ ${PROJECT_SOURCE_DIR}/LICENSE LICENSE_HEX HEX)
file(READ ${PROJECT_SOURCE_DIR}/THIRD-PARTY-NOTICES.txt NOTICES_HEX HEX)
string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," LICENSES_BYTES "${LICENSE_HEX}0a0a${NOTICES_HEX}")
file(CONFIGURE OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/generated/licenses.h
     CONTENT "static const unsigned char kLicenses[] = {@LICENSES_BYTES@};\n" @ONLY)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
             ${PROJECT_SOURCE_DIR}/LICENSE ${PROJECT_SOURCE_DIR}/THIRD-PARTY-NOTICES.txt)
target_include_directories(NetAnalyzer PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/generated)
target_link_libraries(NetAnalyzer PRIVATE netanalyzer_core imgui)
netanalyzer_set_warnings(NetAnalyzer)
if(MSVC)
  target_link_options(NetAnalyzer PRIVATE /ENTRY:mainCRTStartup)  # main() sin consola
endif()

# El ejecutable queda en build/Release (o build/<Config>), igual en todos los generadores.
set_target_properties(NetAnalyzer PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/$<CONFIG>)

// Detección de conexiones periódicas ("beaconing"): un programa que contacta con el mismo host cada N
// segundos. Es típico del malware que consulta a su servidor de control, pero también de la telemetría,
// los actualizadores y los clientes de correo: es un indicio, no un veredicto.
#pragma once

#include <deque>

struct Beacon {
    static constexpr int kMinGaps = 6;        // intervalos necesarios para opinar
    static constexpr int kPeriodicScore = 80;  // un ±20 % de variación aleatoria aún lo supera
    double period = 0;  // segundos (mediana de los intervalos)
    int score = -1;     // 0-100, regularidad; -1 = aún no hay datos suficientes
    bool periodic() const { return score >= kPeriodicScore; }
};

// `opens`: instantes de apertura en orden. Solo cuentan los posteriores a `from` (como mucho los 64 últimos).
// Las aperturas separadas por menos de `minPeriod` / 2 se toman como una sola (reintentos, conexiones en
// paralelo) y no se informa de periodos menores que `minPeriod`: con un muestreo de varios segundos
// cualquier tráfico continuo parecería regular.
Beacon detectBeacon(const std::deque<double>& opens, double from, double minPeriod);

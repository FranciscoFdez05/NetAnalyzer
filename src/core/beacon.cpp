#include "core/beacon.h"

#include <algorithm>
#include <cmath>
#include <vector>

namespace {
double median(std::vector<double> v) {
    const auto mid = v.begin() + std::ptrdiff_t(v.size() / 2);
    std::nth_element(v.begin(), mid, v.end());
    if (v.size() % 2) return *mid;
    return (*mid + *std::max_element(v.begin(), mid)) / 2;
}
}  // namespace

Beacon detectBeacon(const std::deque<double>& opens, double from, double minPeriod) {
    constexpr size_t kMaxOpens = 64;
    Beacon out;
    std::vector<double> gaps;
    double groupStart = -1, prev = -1;
    for (size_t i = opens.size() > kMaxOpens ? opens.size() - kMaxOpens : 0; i < opens.size(); ++i) {
        const double t = opens[i];
        if (t < from) continue;
        if (prev < 0 || t - prev >= minPeriod / 2) {
            if (groupStart >= 0) gaps.push_back(t - groupStart);
            groupStart = t;
        }
        prev = t;
    }
    if (gaps.size() < size_t(Beacon::kMinGaps)) return out;
    const double m = median(gaps);
    if (m < minPeriod) return out;

    // Dispersión robusta (desviación absoluta mediana): un hueco suelto, por una pausa o un contacto
    // perdido, no arruina el resultado. Con intervalos aleatorios (exponenciales) sale alrededor de 0.
    std::vector<double> dev;
    size_t near = 0;
    for (double g : gaps) {
        dev.push_back(std::fabs(g - m));
        near += std::fabs(g - m) <= m * 0.25;
    }
    const double regularity = std::max(0.0, 1.0 - 1.4826 * median(dev) / m);
    // La mediana solo mira la mitad de los datos: se exige además que la mayoría de intervalos se parezca.
    const double share = std::min(1.0, double(near) / double(gaps.size()) / 0.75);
    out.period = m;
    out.score = int(std::lround(100 * regularity * share));
    return out;
}

// Optional native kernels for fermentanyl.
//
// Built only when SKBUILD_WHEEL_CMAKE=true; without the extension the Python
// fallback in fermentanyl/_native_fallback.py provides identical behaviour.

#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace py = pybind11;

namespace {

constexpr std::uint64_t kMask32 = 0xFFFFFFFFULL;
constexpr std::uint64_t kMask48 = (1ULL << 48) - 1;
constexpr std::uint64_t kJavaMultiplier = 0x5DEECE66DULL;
constexpr std::uint64_t kJavaIncrement = 0xBULL;
constexpr int kMtN = 624;
constexpr int kMtM = 397;
constexpr std::uint32_t kMtMatrixA = 0x9908B0DFU;

std::uint32_t temper(std::uint32_t value) {
    value ^= value >> 11;
    value ^= (value << 7) & 0x9D2C5680U;
    value ^= (value << 15) & 0xEFC60000U;
    value ^= value >> 18;
    return value;
}

void init_genrand(std::uint32_t seed, std::uint32_t state[kMtN]) {
    state[0] = seed;
    for (std::uint32_t index = 1; index < kMtN; ++index) {
        const std::uint32_t previous = state[index - 1];
        state[index] =
            1812433253U * (previous ^ (previous >> 30)) + index;
    }
}

void twist(std::uint32_t state[kMtN]) {
    for (int index = 0; index < kMtN; ++index) {
        const std::uint32_t mixed =
            (state[index] & 0x80000000U) |
            (state[(index + 1) % kMtN] & 0x7FFFFFFFU);
        state[index] = state[(index + kMtM) % kMtN] ^ (mixed >> 1) ^
                       ((mixed & 1U) ? kMtMatrixA : 0U);
    }
}

bool java_matches(std::uint64_t seed, const std::vector<std::uint64_t> &observed) {
    std::uint64_t state = (seed ^ kJavaMultiplier) & kMask48;
    for (const auto value : observed) {
        state = (state * kJavaMultiplier + kJavaIncrement) & kMask48;
        if ((state >> 16) != (value & kMask32)) {
            return false;
        }
    }
    return true;
}

bool php_matches(std::uint32_t seed, const std::vector<std::uint64_t> &observed) {
    std::uint32_t state[kMtN];
    init_genrand(seed, state);
    twist(state);
    int index = 0;
    for (const auto value : observed) {
        if (index >= kMtN) {
            twist(state);
            index = 0;
        }
        if ((temper(state[index]) >> 1) != (value & kMask32)) {
            return false;
        }
        ++index;
    }
    return true;
}

bool mt19937_matches(std::uint32_t seed, const std::vector<std::uint64_t> &observed) {
    std::uint32_t state[kMtN];
    init_genrand(seed, state);
    int index = kMtN;
    for (const auto value : observed) {
        if (index >= kMtN) {
            twist(state);
            index = 0;
        }
        if (temper(state[index]) != (value & kMask32)) {
            return false;
        }
        ++index;
    }
    return true;
}

std::optional<std::uint64_t> seed_search(
    const std::string &generator,
    const std::vector<std::uint64_t> &observed,
    std::uint64_t max_seed) {
    if (observed.empty()) {
        throw py::value_error("at least one observed output is required");
    }
    if (max_seed == 0) {
        throw py::value_error("max_seed must be positive");
    }
    const bool is_java = generator == "java";
    const bool is_php = generator == "php_mt_rand";
    const bool is_mt = generator == "mt19937";
    if (!is_java && !is_php && !is_mt) {
        throw py::value_error(
            "unknown generator '" + generator +
            "'; known: java, mt19937, php_mt_rand");
    }

    std::optional<std::uint64_t> result;
    {
        py::gil_scoped_release release;
        for (std::uint64_t seed = 0; seed < max_seed; ++seed) {
            const bool matched =
                is_java ? java_matches(seed, observed)
                        : (is_php ? php_matches(static_cast<std::uint32_t>(seed),
                                                observed)
                                  : mt19937_matches(
                                        static_cast<std::uint32_t>(seed), observed));
            if (matched) {
                result = seed;
                break;
            }
        }
    }
    return result;
}

}  // namespace

PYBIND11_MODULE(_native, module) {
    module.doc() =
        "Optional native seed-search kernels for fermentanyl (GIL released).";
    module.attr("IS_NATIVE") = true;
    module.def(
        "seed_search", &seed_search, py::arg("generator"), py::arg("observed"),
        py::arg("max_seed"),
        "Search seeds for java, php_mt_rand or mt19937; returns None if absent.");
}

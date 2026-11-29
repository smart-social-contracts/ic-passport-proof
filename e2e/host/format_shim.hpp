// For Ubuntu 22.04 only (e2e/prover-host.sh): libstdc++ 12 has no <format>, and the prover's source set calls std::format
// once, in an error message of acir_format.cpp ("... at opcode index {} failed"). This stands in for that call: each "{}"
// takes the next argument, written with operator<<. Force-included with -include; never used where libstdc++ 13+ exists.
#pragma once
#include <sstream>
#include <string>
#include <string_view>

namespace std {
inline void ipp_format_rest(ostringstream& out, string_view text) { out << text; }

template <typename First, typename... Rest>
void ipp_format_rest(ostringstream& out, string_view text, const First& first, const Rest&... rest)
{
    const size_t at = text.find("{}");
    if (at == string_view::npos) {
        out << text;
        return;
    }
    out << text.substr(0, at) << first;
    ipp_format_rest(out, text.substr(at + 2), rest...);
}

template <typename... Args> string format(string_view text, const Args&... args)
{
    ostringstream out;
    ipp_format_rest(out, text, args...);
    return out.str();
}
} // namespace std

// The two things the prover needs from Barretenberg that its C entry point (bbapi) does not offer.
#include "barretenberg/common/thread.hpp"
#include "barretenberg/common/throw_or_abort.hpp"
#include "barretenberg/srs/factories/get_bn254_crs.hpp"

// The number of threads Barretenberg uses for work started from the calling thread.
extern "C" void ipp_set_threads(uint32_t threads)
{
    bb::set_parallel_for_concurrency(threads);
}

// This replaces srs/factories/get_bn254_crs.cpp, which build.rs leaves out: it reads the SRS from bb's cache
// directory and downloads it over HTTP when it is missing. The prover hands the SRS to bbapi from memory
// (SrsInitSrs), and it must contain no code that opens a connection (R2).
namespace bb {
std::vector<g1::affine_element> get_bn254_g1_data(const std::filesystem::path&, size_t, bool)
{
    throw_or_abort("this build takes the SRS from memory only");
}
} // namespace bb

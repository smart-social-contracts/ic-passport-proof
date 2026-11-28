// Minimal Barretenberg benchmark driver for Android: replays length-prefixed msgpack bbapi requests
// (the framing `bb msgpack run` uses: 4-byte little-endian length, then a msgpack [command] tuple)
// through the C entry point of libbb-external.a (bb 6.0.0), times each one, and writes the
// responses in the same framing.
//   bbapi_bench <requests.bin> <responses.bin>
// Request 0 is expected to be SrsInitSrs, the rest CircuitProve. Before each request after the
// first, the peak-RSS counter is reset (/proc/self/clear_refs = 5), so the peak reported for a
// proof does not include loading the SRS. Thread count: HARDWARE_CONCURRENCY (bb reads it).
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <sys/resource.h>
#include <vector>

extern "C" void bbapi(const uint8_t* input_in, size_t input_len_in, uint8_t** output_out, size_t* output_len_out);

// bb links libdeflate for gzip; CircuitProve with uncompressed bytecode and witness never calls it.
extern "C" {
#define BB_STUB(name)                                                                                                 \
    void* name()                                                                                                      \
    {                                                                                                                 \
        std::fprintf(stderr, "bbapi_bench: %s called, but gzip is not linked in\n", #name);                           \
        std::abort();                                                                                                 \
    }
BB_STUB(libdeflate_alloc_compressor)
BB_STUB(libdeflate_alloc_decompressor)
BB_STUB(libdeflate_free_compressor)
BB_STUB(libdeflate_free_decompressor)
BB_STUB(libdeflate_gzip_compress)
BB_STUB(libdeflate_gzip_compress_bound)
BB_STUB(libdeflate_gzip_decompress)
}

static long status_kb(const char* key)
{
    std::ifstream f("/proc/self/status");
    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind(key, 0) == 0) {
            return std::strtol(line.c_str() + std::strlen(key), nullptr, 10);
        }
    }
    return -1;
}

static void reset_peak_rss()
{
    if (FILE* f = std::fopen("/proc/self/clear_refs", "w")) {
        std::fputs("5", f);
        std::fclose(f);
    }
}

int main(int argc, char** argv)
{
    if (argc != 3) {
        std::fprintf(stderr, "usage: %s <requests.bin> <responses.bin>\n", argv[0]);
        return 2;
    }
    std::FILE* in = std::fopen(argv[1], "rb");
    std::FILE* out = std::fopen(argv[2], "wb");
    if (!in || !out) {
        std::perror("open");
        return 2;
    }
    const char* threads = std::getenv("HARDWARE_CONCURRENCY");
    for (int i = 0;; i++) {
        uint32_t len = 0;
        if (std::fread(&len, 4, 1, in) != 1) {
            break;
        }
        std::vector<uint8_t> req(len);
        if (std::fread(req.data(), 1, len, in) != len) {
            std::fprintf(stderr, "truncated request %d\n", i);
            return 1;
        }
        if (i > 0) {
            reset_peak_rss();
        }
        long rss_before = status_kb("VmRSS:");
        uint8_t* resp = nullptr;
        size_t resp_len = 0;
        auto t0 = std::chrono::steady_clock::now();
        bbapi(req.data(), req.size(), &resp, &resp_len);
        auto t1 = std::chrono::steady_clock::now();
        std::vector<uint8_t>().swap(req);
        double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        long hwm = status_kb("VmHWM:");
        struct rusage ru {};
        getrusage(RUSAGE_SELF, &ru);
        std::printf("request %d: %.1f ms, VmHWM %ld kB (peak since reset), VmRSS before %ld kB, ru_maxrss %ld kB, "
                    "response %zu bytes, threads %s\n",
                    i, ms, hwm, rss_before, ru.ru_maxrss, resp_len, threads ? threads : "(default)");
        std::fflush(stdout);
        uint32_t rl = static_cast<uint32_t>(resp_len);
        std::fwrite(&rl, 4, 1, out);
        std::fwrite(resp, 1, resp_len, out);
        // The response buffer comes from bb's allocator (aligned_alloc), so free() releases it.
        std::free(resp);
    }
    std::fclose(out);
    std::fclose(in);
    return 0;
}

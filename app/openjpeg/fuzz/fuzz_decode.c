/*
 * The libFuzzer target of the photo decoder: whatever bytes it is given go to decode(), the function the JNI function calls
 * (jpeg2000.c is included, so its static functions are the ones under test). The last two bytes of the input are not part
 * of the picture: they choose the size that is wanted (1 to 200 pixels each way), so that the fuzzer also reaches the
 * decoder's choice of how many resolution levels to leave out, which the app's fixed 144 x 192 reaches only for large
 * pictures. A picture followed by two bytes is still a picture to a decoder (what follows a codestream is ignored).
 * Built and run by openjpeg/fuzz.sh, with AddressSanitizer and UBSan, never part of the app.
 */
#include <stddef.h>
#include <stdint.h>

#include "jpeg2000.c"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;
    int wanted_width = 1 + data[size - 2] % 200;
    int wanted_height = 1 + data[size - 1] % 200;
    uint32_t width = 0, height = 0;
    jint *pixels = decode(data, size - 2, wanted_width, wanted_height, &width, &height);
    free(pixels);
    return 0;
}

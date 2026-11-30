/*
 * The libFuzzer target of the photo decoder: whatever bytes it is given go to decode(), the function the JNI function calls
 * (jpeg2000.c is included, so its static functions are the ones under test). Built and run by openjpeg/fuzz.sh, with
 * AddressSanitizer and UBSan, never part of the app.
 */
#include <stddef.h>
#include <stdint.h>

#include "jpeg2000.c"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint32_t width = 0, height = 0;
    jint *pixels = decode(data, size, 144, 192, &width, &height);
    free(pixels);
    return 0;
}

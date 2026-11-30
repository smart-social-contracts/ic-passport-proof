/*
 * Decodes the JPEG 2000 face picture of a passport (DG2) to pixels, in memory, with OpenJPEG.
 *
 * What goes in is untrusted: the chip's bytes match the hash in its security object, but nothing on the phone checks
 * who signed that object. So what the file promises is read and limited before OpenJPEG is given the file. What is bounded,
 * exactly:
 *   - the size of the input (1 MiB), and, for a JP2 file, that its codestream box reaches the end of the input (OpenJPEG
 *     reads the codestream to the end of the input, so a box that ends early would hide what follows it from the checks);
 *   - the SIZ marker segment that opens every codestream (the picture's size, its number of components, its tiles), because
 *     OpenJPEG allocates for the tiles and the components while it reads that header;
 *   - every marker segment after it (markers_acceptable), against an allow-list of the markers a face picture has: the
 *     number of quality layers, wavelet levels and precincts, and no progression order changes, because a file of a thousand
 *     bytes can ask for 63491 layers and 28 levels and keep a decoder busy for twenty seconds (a finding of the fuzzer). A
 *     marker that is not on the list is refused, because OpenJPEG skips an unknown marker by looking for the next one it
 *     knows, not by the length the file gives, so a segment this walk skipped could hold what OpenJPEG then reads (an EOC or
 *     an SOD before the first tile-part is such a marker too: OpenJPEG has no handler for either in the main header);
 *   - a palette: a JP2 file with a palette box (pclr, cmap) is refused, and OpenJPEG is told to ignore the palette, the
 *     component mapping and the channel definitions (OPJ_DPARAMETERS_IGNORE_PCLR_CMAP_CDEF_FLAG), because it applies a
 *     palette while it decodes, after everything above, and turns one component into up to 255;
 *   - what OpenJPEG read, once more, for every component.
 * Not bounded: the time a decode takes (what a file may ask is bounded, not timed). Every failure ends in the same way: the
 * function returns null. The library is given no file, no network and no logging: it reads from the array it is handed, and
 * no message handler is set, so it prints nothing. HTJ2K (the high throughput code-blocks) is left out: ht_stub.c refuses it.
 *
 * The picture is decoded at the smallest scale that still has at least the wanted size (a JPEG 2000 codestream can
 * be decoded at half, a quarter, ... of its size by leaving out its finest levels), which is also what keeps the
 * memory small. Only 8 bit grey and colour pictures matter for a face, but other depths are scaled to 8 bits.
 */
#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "openjpeg.h"

/* No face picture on a chip comes near these (they are 0.2 to 0.5 megapixels, grey or colour, in one tile or a few). */
#define MAX_INPUT_BYTES (1 << 20)
#define MAX_SIDE 4096
#define MAX_PIXELS 2000000
#define MAX_COMPONENTS 4
#define MAX_TILES 1024
/* What a coding style may ask of the decoder: face pictures use one to a dozen layers and five or six wavelet levels. */
#define MAX_LAYERS 16
#define MAX_DECOMPOSITION_LEVELS 10
#define MIN_PRECINCT_EXPONENT 4
#define MAX_WANTED_SIDE 4096
#define STREAM_BUFFER 65536

static const uint8_t JP2_SIGNATURE[12] = {0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x0D, 0x0A, 0x87, 0x0A};
static const uint8_t J2K_SIGNATURE[4] = {0xFF, 0x4F, 0xFF, 0x51};

typedef struct {
    const uint8_t *bytes;
    size_t size;
    size_t position;
} Source;

static OPJ_SIZE_T source_read(void *buffer, OPJ_SIZE_T count, void *user) {
    Source *source = (Source *)user;
    if (source->position >= source->size) return (OPJ_SIZE_T)-1;
    size_t left = source->size - source->position;
    size_t n = count < left ? count : left;
    memcpy(buffer, source->bytes + source->position, n);
    source->position += n;
    return n;
}

static OPJ_OFF_T source_skip(OPJ_OFF_T count, void *user) {
    Source *source = (Source *)user;
    if (count < 0) return (OPJ_OFF_T)-1;
    size_t left = source->size - source->position;
    size_t n = (uint64_t)count < left ? (size_t)count : left;
    source->position += n;
    return (OPJ_OFF_T)n;
}

static OPJ_BOOL source_seek(OPJ_OFF_T offset, void *user) {
    Source *source = (Source *)user;
    if (offset < 0 || (uint64_t)offset > source->size) return OPJ_FALSE;
    source->position = (size_t)offset;
    return OPJ_TRUE;
}

/* How many finest levels to leave out: the largest r for which the picture, halved r times, is still at least as large
 * as the wanted size in the direction that limits it. The same rule as Thumbnail.sampleSize in the app's core. */
static int levels_to_skip(uint32_t width, uint32_t height, int wanted_width, int wanted_height) {
    int r = 0;
    while (((uint64_t)wanted_width << (r + 1)) <= width || ((uint64_t)wanted_height << (r + 1)) <= height) r++;
    return r;
}

/* The sample of a component at the place of pixel (x, y) of the first component, as 0..255. */
static int sample8(const opj_image_comp_t *c, uint32_t x, uint32_t y, uint32_t width, uint32_t height) {
    uint32_t cx = (uint32_t)(((uint64_t)x * c->w) / width);
    uint32_t cy = (uint32_t)(((uint64_t)y * c->h) / height);
    int64_t v = c->data[(size_t)cy * c->w + cx];
    if (c->sgnd) v += (int64_t)1 << (c->prec - 1);
    int64_t top = ((int64_t)1 << c->prec) - 1;
    if (v < 0) v = 0;
    if (v > top) v = top;
    if (c->prec > 8) return (int)(v >> (c->prec - 8));
    if (c->prec < 8) return (int)(v * 255 / top);
    return (int)v;
}

static int clamp8(double v) { return v < 0 ? 0 : v > 255 ? 255 : (int)(v + 0.5); }

/* Why: a picture that says it is CMYK or e-YCC cannot be turned into a face by guessing. */
static int usable(const opj_image_t *image) {
    if (image->numcomps < 1 || image->numcomps > 4) return 0;
    if (image->color_space == OPJ_CLRSPC_CMYK || image->color_space == OPJ_CLRSPC_EYCC) return 0;
    for (uint32_t i = 0; i < image->numcomps; i++) {
        const opj_image_comp_t *c = &image->comps[i];
        if (c->prec < 1 || c->prec > 16 || c->w == 0 || c->h == 0) return 0;
    }
    return 1;
}

/* The pixels as 0xAARRGGBB, with full opacity, in a new array; null if the picture is not usable. */
static jint *to_argb(const opj_image_t *image, uint32_t *out_width, uint32_t *out_height) {
    if (!usable(image) || image->comps[0].data == NULL) return NULL;
    uint32_t width = image->comps[0].w, height = image->comps[0].h;
    if (width > MAX_SIDE || height > MAX_SIDE || (uint64_t)width * height > MAX_PIXELS) return NULL;
    int colour = image->numcomps >= 3;
    for (uint32_t i = 0; i < (colour ? 3u : 1u); i++) {
        if (image->comps[i].data == NULL) return NULL;
    }
    /* Colour with the chroma at a lower resolution is YCbCr, even when the file does not say so. */
    int ycc = colour && (image->color_space == OPJ_CLRSPC_SYCC ||
                         image->comps[1].dx != image->comps[0].dx || image->comps[1].dy != image->comps[0].dy);

    jint *pixels = (jint *)malloc((size_t)width * height * sizeof(jint));
    if (pixels == NULL) return NULL;
    for (uint32_t y = 0; y < height; y++) {
        for (uint32_t x = 0; x < width; x++) {
            int r, g, b;
            if (!colour) {
                r = g = b = sample8(&image->comps[0], x, y, width, height);
            } else {
                int a = sample8(&image->comps[0], x, y, width, height);
                int p = sample8(&image->comps[1], x, y, width, height);
                int q = sample8(&image->comps[2], x, y, width, height);
                if (ycc) {
                    r = clamp8(a + 1.402 * (q - 128));
                    g = clamp8(a - 0.344136 * (p - 128) - 0.714136 * (q - 128));
                    b = clamp8(a + 1.772 * (p - 128));
                } else {
                    r = a;
                    g = p;
                    b = q;
                }
            }
            pixels[(size_t)y * width + x] = (jint)(0xFF000000u | ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b);
        }
    }
    *out_width = width;
    *out_height = height;
    return pixels;
}

static uint32_t be16(const uint8_t *p) { return ((uint32_t)p[0] << 8) | p[1]; }

static uint64_t be32(const uint8_t *p) { return ((uint64_t)p[0] << 24) | ((uint64_t)p[1] << 16) | ((uint64_t)p[2] << 8) | p[3]; }

/* Whether the header box of a JP2 file (the payload of "jp2h") holds a palette or a component mapping: none of a face's does. */
static int jp2_header_has_palette(const uint8_t *header, size_t length) {
    size_t position = 0;
    for (int boxes = 0; boxes < 64 && position + 8 <= length; boxes++) {
        uint64_t box = be32(header + position);
        if (box == 0) box = length - position;
        if (box < 8 || box > length - position) return 1; /* a length that does not hold together is not a face either */
        if (memcmp(header + position + 4, "pclr", 4) == 0 || memcmp(header + position + 4, "cmap", 4) == 0) return 1;
        position += (size_t)box;
    }
    return 0;
}

/*
 * Where the codestream is: at the start of a bare one, inside the first "jp2c" box of a JP2 file (the boxes are walked
 * the way OpenJPEG walks them: each says its own length, 0 meaning "to the end", 1 meaning a 64 bit length follows). A JP2
 * file with a palette is refused, and so is one whose codestream box ends before the end of the input: OpenJPEG goes on
 * reading the codestream to the end of the input, so what followed the box would not have been checked.
 */
static int codestream_of(const uint8_t *bytes, size_t size, const uint8_t **start, size_t *length) {
    if (size >= sizeof J2K_SIGNATURE && memcmp(bytes, J2K_SIGNATURE, sizeof J2K_SIGNATURE) == 0) {
        *start = bytes;
        *length = size;
        return 1;
    }
    size_t position = 0;
    for (int boxes = 0; boxes < 64 && position + 8 <= size; boxes++) {
        uint64_t box = be32(bytes + position);
        size_t header = 8;
        if (box == 1) {
            if (position + 16 > size) return 0;
            box = (be32(bytes + position + 8) << 32) | be32(bytes + position + 12);
            header = 16;
        } else if (box == 0) {
            box = size - position;
        }
        if (box < header || box > size - position) return 0;
        if (memcmp(bytes + position + 4, "jp2h", 4) == 0 && jp2_header_has_palette(bytes + position + header, (size_t)box - header)) return 0;
        if (memcmp(bytes + position + 4, "jp2c", 4) == 0) {
            if ((size_t)box != size - position) return 0;
            *start = bytes + position + header;
            *length = (size_t)box - header;
            return *length >= sizeof J2K_SIGNATURE && memcmp(*start, J2K_SIGNATURE, sizeof J2K_SIGNATURE) == 0;
        }
        position += (size_t)box;
    }
    return 0;
}

/*
 * The SIZ marker segment of a codestream (ISO/IEC 15444-1 A.5.1): SOC, SIZ, Lsiz, Rsiz, Xsiz, Ysiz, XOsiz, YOsiz, XTsiz,
 * YTsiz, XTOsiz, YTOsiz, Csiz, and for each component Ssiz, XRsiz, YRsiz. Accepted only for a picture of at most
 * MAX_PIXELS, MAX_COMPONENTS components and MAX_TILES tiles; the other components cannot be larger than the picture
 * (they are at most as large as its grid), so this bounds everything OpenJPEG allocates while it reads the header.
 */
static int siz_acceptable(const uint8_t *cs, size_t length) {
    if (length < 42) return 0;
    uint32_t components = be16(cs + 40);
    if (components < 1 || components > MAX_COMPONENTS) return 0;
    if (be16(cs + 4) != 38 + 3 * components || length < 4 + (size_t)be16(cs + 4)) return 0;
    uint64_t x1 = be32(cs + 8), y1 = be32(cs + 12), x0 = be32(cs + 16), y0 = be32(cs + 20);
    uint64_t tile_width = be32(cs + 24), tile_height = be32(cs + 28), tile_x0 = be32(cs + 32), tile_y0 = be32(cs + 36);
    if (x1 <= x0 || y1 <= y0) return 0;
    uint64_t width = x1 - x0, height = y1 - y0;
    if (width > MAX_SIDE || height > MAX_SIDE || width * height > MAX_PIXELS) return 0;
    /* The tile grid starts at or before the picture and its first tile reaches into it. */
    if (tile_width == 0 || tile_height == 0 || tile_x0 > x0 || tile_y0 > y0 || tile_x0 + tile_width <= x0 || tile_y0 + tile_height <= y0) return 0;
    uint64_t tiles_across = (x1 - tile_x0 + tile_width - 1) / tile_width;
    uint64_t tiles_down = (y1 - tile_y0 + tile_height - 1) / tile_height;
    if (tiles_across > MAX_TILES || tiles_down > MAX_TILES || tiles_across * tiles_down > MAX_TILES) return 0;
    for (uint32_t i = 0; i < components; i++) {
        const uint8_t *c = cs + 42 + 3 * i;
        if ((uint32_t)(c[0] & 0x7F) + 1 > 16 || c[1] == 0 || c[2] == 0) return 0;
    }
    return 1;
}

/*
 * The parameters of a coding style (SPcod of a COD segment, SPcoc of a COC segment, ISO/IEC 15444-1 A.6.1, A.6.2): the number
 * of decomposition levels, the code-block size and style, the transform, and the precinct sizes if [precincts] says they are
 * given. [length] is what is left of the segment. HT code-blocks (style bit 0x40) are refused here, as the decoder would.
 */
static int coding_style_acceptable(const uint8_t *parameters, size_t length, int precincts) {
    if (length < 5) return 0;
    unsigned levels = parameters[0];
    if (levels > MAX_DECOMPOSITION_LEVELS) return 0;
    unsigned width_exponent = (unsigned)(parameters[1] & 0x0F) + 2, height_exponent = (unsigned)(parameters[2] & 0x0F) + 2;
    if (width_exponent > 10 || height_exponent > 10 || width_exponent + height_exponent > 12) return 0;
    if (parameters[3] & 0xC0) return 0;
    if (precincts) {
        if (length < 5 + (size_t)levels + 1) return 0;
        for (unsigned r = 0; r <= levels; r++) {
            uint8_t size = parameters[5 + r];
            if ((size & 0x0F) < MIN_PRECINCT_EXPONENT || (size >> 4) < MIN_PRECINCT_EXPONENT) return 0;
        }
    }
    return 1;
}

/*
 * The marker segments after SIZ, up to the end of the codestream, against an allow-list: SOT, SOD, EOC, COD, COC, QCD, QCC,
 * RGN, COM, TLM, PLM, PLT, PPM, PPT and CRG, and nothing else (not POC, CAP, CPF, CBD, MCT, MCC, MCO, and not a marker
 * this does not know: OpenJPEG skips those by hunting for the next marker it knows, not by their length). The main header's
 * COD and COC may not ask for more than MAX_LAYERS layers, MAX_DECOMPOSITION_LEVELS levels or precincts smaller than 16
 * samples, and the headers of the tile-parts may carry no COD or COC at all (so the limits hold for every tile). The
 * segments are walked by their own lengths, and each tile-part by the Psot of its SOT, as OpenJPEG does: a malformed length
 * ends the walk and the picture. Whatever follows the EOC is not read by OpenJPEG either, but only an EOC after a tile-part
 * is an EOC: OpenJPEG has no handler for an EOC or an SOD in the main header, treats it like an unknown marker and skips to
 * the next marker it knows, which could be a COD this walk never read. So an EOC before any SOT, and an SOD outside a
 * tile-part, are refused.
 */
static int markers_acceptable(const uint8_t *cs, size_t length) {
    size_t position = 4 + (size_t)be16(cs + 4); /* SOC, then SIZ with its two marker bytes and its Lsiz bytes */
    size_t tile_part_end = 0;
    int in_tile_part = 0, seen_sot = 0;
    while (position + 2 <= length) {
        if (cs[position] != 0xFF) return 0;
        unsigned marker = cs[position + 1];
        if (marker == 0xD9) {
            if (!seen_sot) return 0; /* an EOC in the main header: OpenJPEG skips it and reads on */
            return 1;
        }
        if (marker == 0x93) { /* SOD: what follows is the tile-part's data, to its end */
            if (!in_tile_part) return 0; /* an SOD with no SOT before it: the same */
            if (tile_part_end == 0) return 1; /* Psot 0: to the end of the codestream */
            if (tile_part_end < position + 2 || tile_part_end > length) return 0;
            position = tile_part_end;
            in_tile_part = 0;
            continue;
        }
        if (position + 4 > length) return 0;
        size_t segment = be16(cs + position + 2); /* counts its own two length bytes */
        if (segment < 2 || position + 2 + segment > length) return 0;
        const uint8_t *body = cs + position + 4;
        size_t body_length = segment - 2;
        if (marker == 0x90) { /* SOT: Isot (2), Psot (4), TPsot (1), TNsot (1) */
            if (body_length != 8) return 0;
            uint64_t psot = be32(body + 2);
            if (psot != 0 && psot < 14) return 0;
            tile_part_end = psot == 0 ? 0 : position + (size_t)psot;
            in_tile_part = 1;
            seen_sot = 1;
        } else if (marker == 0x52) { /* COD: Scod (1), progression (1), layers (2), colour transform (1), then SPcod */
            if (in_tile_part || body_length < 5 + 5) return 0;
            if (be16(body + 2) < 1 || be16(body + 2) > MAX_LAYERS) return 0;
            if (!coding_style_acceptable(body + 5, body_length - 5, body[0] & 1)) return 0;
        } else if (marker == 0x53) { /* COC: Ccoc (1 byte with at most 256 components), Scoc (1), then SPcoc */
            if (in_tile_part || body_length < 2 + 5) return 0;
            if (!coding_style_acceptable(body + 2, body_length - 2, body[1] & 1)) return 0;
        } else if (marker != 0x5C && marker != 0x5D && marker != 0x5E && marker != 0x64 && marker != 0x55 && marker != 0x57 &&
                   marker != 0x58 && marker != 0x60 && marker != 0x61 && marker != 0x63) {
            return 0; /* QCD, QCC, RGN, COM, TLM, PLM, PLT, PPM, PPT, CRG are the others that may stay; everything else goes */
        }
        position += 2 + segment;
    }
    return 1;
}

/* What OpenJPEG read, checked for every component, not only the first: their sizes and the sum of them. */
static int header_acceptable(const opj_image_t *image) {
    if (image->numcomps < 1 || image->numcomps > MAX_COMPONENTS || image->comps == NULL) return 0;
    uint64_t samples = 0;
    for (uint32_t i = 0; i < image->numcomps; i++) {
        const opj_image_comp_t *c = &image->comps[i];
        if (c->w == 0 || c->h == 0 || c->w > MAX_SIDE || c->h > MAX_SIDE || (uint64_t)c->w * c->h > MAX_PIXELS) return 0;
        samples += (uint64_t)c->w * c->h;
    }
    return samples <= (uint64_t)MAX_COMPONENTS * MAX_PIXELS;
}

/* Decodes [bytes] at the scale [wanted_width] x [wanted_height] allows. Null in every case that is not a picture. */
static jint *decode(const uint8_t *bytes, size_t size, int wanted_width, int wanted_height, uint32_t *width, uint32_t *height) {
    OPJ_CODEC_FORMAT format;
    const uint8_t *codestream;
    size_t codestream_length;
    if (size >= sizeof JP2_SIGNATURE && memcmp(bytes, JP2_SIGNATURE, sizeof JP2_SIGNATURE) == 0) {
        format = OPJ_CODEC_JP2;
    } else if (size >= sizeof J2K_SIGNATURE && memcmp(bytes, J2K_SIGNATURE, sizeof J2K_SIGNATURE) == 0) {
        format = OPJ_CODEC_J2K;
    } else {
        return NULL;
    }
    /* Before OpenJPEG sees a byte: what the picture promises must be small. */
    if (!codestream_of(bytes, size, &codestream, &codestream_length) || !siz_acceptable(codestream, codestream_length) ||
        !markers_acceptable(codestream, codestream_length)) {
        return NULL;
    }

    Source source = {bytes, size, 0};
    opj_stream_t *stream = opj_stream_create(STREAM_BUFFER, OPJ_TRUE);
    opj_codec_t *codec = opj_create_decompress(format);
    opj_image_t *image = NULL;
    jint *pixels = NULL;
    opj_dparameters_t parameters;
    uint32_t full_width, full_height;
    int skip;
    if (stream == NULL || codec == NULL) goto done;
    opj_stream_set_read_function(stream, source_read);
    opj_stream_set_skip_function(stream, source_skip);
    opj_stream_set_seek_function(stream, source_seek);
    opj_stream_set_user_data(stream, &source, NULL);
    opj_stream_set_user_data_length(stream, size);

    opj_set_default_decoder_parameters(&parameters);
    /* A palette is applied while the picture is decoded, after every check here, and one component becomes up to 255. */
    parameters.flags |= OPJ_DPARAMETERS_IGNORE_PCLR_CMAP_CDEF_FLAG;
    if (!opj_setup_decoder(codec, &parameters)) goto done;
    if (!opj_read_header(stream, codec, &image) || image == NULL) goto done;

    /* The tiles' size and what the header says of every component, before the decoder allocates for the pixels. */
    if (!header_acceptable(image)) goto done;
    full_width = image->comps[0].w;
    full_height = image->comps[0].h;
    /* A level that the codestream does not have is refused by the library: try fewer. */
    skip = levels_to_skip(full_width, full_height, wanted_width, wanted_height);
    while (skip > 0 && !opj_set_decoded_resolution_factor(codec, (OPJ_UINT32)skip)) skip--;
    /* A refused factor is kept all the same: a codestream with one resolution level (no decomposition) refuses 1, and with
     * 1 still set the decoder looks for the resolution before the first and reads outside its table. Set 0 again. */
    if (skip == 0 && !opj_set_decoded_resolution_factor(codec, 0)) goto done;

    if (!opj_decode(codec, stream, image) || !opj_end_decompress(codec, stream)) goto done;
    pixels = to_argb(image, width, height);

done:
    if (image != NULL) opj_image_destroy(image);
    if (codec != NULL) opj_destroy_codec(codec);
    if (stream != NULL) opj_stream_destroy(stream);
    return pixels;
}

/*
 * int[] Jpeg2000.decode(byte[] picture, int wantedWidth, int wantedHeight): { width, height, pixel 0, pixel 1, ... }
 * with the pixels as 0xAARRGGBB row by row, or null.
 */
JNIEXPORT jintArray JNICALL Java_org_smartsocialcontracts_passportproof_jp2_Jpeg2000_decode(
    JNIEnv *env, jclass type, jbyteArray picture, jint wanted_width, jint wanted_height) {
    (void)type;
    if (picture == NULL || wanted_width < 1 || wanted_width > MAX_WANTED_SIDE || wanted_height < 1 || wanted_height > MAX_WANTED_SIDE) {
        return NULL;
    }
    jsize size = (*env)->GetArrayLength(env, picture);
    if (size < 12 || size > MAX_INPUT_BYTES) return NULL;
    uint8_t *bytes = (uint8_t *)malloc((size_t)size);
    if (bytes == NULL) return NULL;
    (*env)->GetByteArrayRegion(env, picture, 0, size, (jbyte *)bytes);
    if ((*env)->ExceptionCheck(env)) {
        free(bytes);
        return NULL;
    }

    uint32_t width = 0, height = 0;
    jint *pixels = decode(bytes, (size_t)size, wanted_width, wanted_height, &width, &height);
    free(bytes);
    if (pixels == NULL) return NULL;

    jsize count = (jsize)(width * height);
    jintArray result = (*env)->NewIntArray(env, count + 2);
    if (result != NULL) {
        jint header[2] = {(jint)width, (jint)height};
        (*env)->SetIntArrayRegion(env, result, 0, 2, header);
        (*env)->SetIntArrayRegion(env, result, 2, count, pixels);
    }
    free(pixels);
    return result;
}

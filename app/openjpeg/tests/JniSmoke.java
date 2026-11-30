import java.awt.image.BufferedImage;
import java.io.File;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Random;
import javax.imageio.ImageIO;
import org.smartsocialcontracts.passportproof.jp2.Jpeg2000;

/**
 * Runs libippjp2.so through its JNI function. The pictures are the made-up faces of tools/synthetic-passport/faces:
 * face.png is the picture, face.jp2 holds it losslessly, face.j2k lossily, face-grey.jp2 in grey.
 */
public class JniSmoke {
    private static File faces;
    private static File regressions;
    private static BufferedImage reference;

    public static void main(String[] args) throws Exception {
        faces = new File(args[0]);
        regressions = new File(args[1]);
        reference = ImageIO.read(new File(faces, "face.png"));
        // First, while the process is still small: what a file promises is refused before OpenJPEG allocates for it.
        refusesPicturesThatPromiseTooMuchBeforeAllocatingForThem();
        aCodingStyleThatAsksForTooMuchWorkIsRefusedAtOnce();
        whatTheWalkOfTheMarkersCannotSeeIsRefused();
        losslessPictureComesBackExactly();
        aPictureWithOneResolutionLevelIsDecodedWholeAndDoesNotCrash();
        aCodestreamThatSaysItIsHighThroughputIsRefused();
        halvedPictureIsTheSizeTheRuleSays();
        lossyCodestreamIsClose();
        greyPictureHasEqualChannels();
        yccPictureIsConverted();
        refusesWhatIsNotAPicture();
        survivesDamagedPictures();
        System.out.println("JniSmoke: ok");
    }

    /** The peak resident memory of this process so far, in kB (Linux). */
    private static long peakKb() throws Exception {
        for (String line : Files.readAllLines(new File("/proc/self/status").toPath())) {
            if (line.startsWith("VmHWM:")) return Long.parseLong(line.replaceAll("[^0-9]", ""));
        }
        throw new AssertionError("no VmHWM in /proc/self/status");
    }

    /**
     * The start of a codestream, SOC and SIZ with the given picture and components ({Ssiz, XRsiz, YRsiz} each), and a few
     * bytes after it that are not a codestream's: enough for OpenJPEG to allocate for what SIZ says, and nothing to decode.
     */
    private static byte[] codestream(long x1, long y1, long x0, long y0, long tileWidth, long tileHeight, long tileX0, long tileY0, int[][] components, int lsiz) {
        ByteBuffer out = ByteBuffer.allocate(4 + 38 + 3 * components.length + 64);
        out.put(new byte[] {(byte) 0xFF, 0x4F, (byte) 0xFF, 0x51});
        out.putShort((short) lsiz).putShort((short) 0);
        for (long value : new long[] {x1, y1, x0, y0, tileWidth, tileHeight, tileX0, tileY0}) out.putInt((int) value);
        out.putShort((short) components.length);
        for (int[] component : components) out.put((byte) component[0]).put((byte) component[1]).put((byte) component[2]);
        return out.array();
    }

    private static byte[] codestream(long width, long height, long tileWidth, long tileHeight, int[][] components) {
        return codestream(width, height, 0, 0, tileWidth, tileHeight, 0, 0, components, 38 + 3 * components.length);
    }

    /** A JP2 file around a codestream: the signature, a file type box and the codestream box. */
    private static byte[] jp2(byte[] codestream) {
        ByteBuffer out = ByteBuffer.allocate(12 + 20 + 8 + codestream.length);
        out.put(new byte[] {0, 0, 0, 12, 'j', 'P', ' ', ' ', 0x0D, 0x0A, (byte) 0x87, 0x0A});
        out.putInt(20).put(new byte[] {'f', 't', 'y', 'p', 'j', 'p', '2', ' '}).putInt(0).put(new byte[] {'j', 'p', '2', ' '});
        out.putInt(8 + codestream.length).put(new byte[] {'j', 'p', '2', 'c'}).put(codestream);
        return out.array();
    }

    private static int[][] components(int count, int subsampling) {
        int[][] components = new int[count][];
        for (int i = 0; i < count; i++) components[i] = new int[] {7, i == 0 ? subsampling : 1, i == 0 ? subsampling : 1};
        return components;
    }

    /**
     * What a crafted file can ask OpenJPEG to allocate while it reads the header: 65535 one-pixel tiles with four
     * components (about 830 MB), 64 components (about 5 GB), a first component subsampled four times so that it looks small
     * beside full-size colour (8000 x 8000 for the others). All are refused from the SIZ marker alone, and the memory of the
     * process does not grow by what they ask for.
     */
    private static void refusesPicturesThatPromiseTooMuchBeforeAllocatingForThem() throws Exception {
        byte[][] crafted = {
            codestream(255, 257, 1, 1, components(4, 1)),
            codestream(100, 100, 100, 100, components(64, 1)),
            codestream(8000, 8000, 8000, 8000, components(3, 4)),
            codestream(2000, 2000, 2000, 2000, components(5, 1)),
            codestream(100, 100, 0, 100, components(3, 1)),
            codestream(100, 100, 100, 100, components(0, 1)),
            codestream(100, 100, 0, 0, 100, 100, 0, 0, components(3, 1), 38 + 3 * 3 + 1),
            codestream(100, 100, 50, 50, 100, 100, 60, 0, components(3, 1), 38 + 3 * 3),
            codestream(100, 100, 100, 100, new int[][] {{7, 0, 1}}),
            codestream(100, 100, 100, 100, new int[][] {{20, 1, 1}}),
            codestream(1 << 31, 1 << 31, 1 << 31, 1 << 31, components(3, 1)),
        };
        // A palette is applied while OpenJPEG decodes, after the size checks: this grey 1400 x 1400 picture would become 255 channels (1.9 GB).
        byte[] palette = Files.readAllBytes(new File(regressions, "palette-255-channels.jp2").toPath());
        // OpenJPEG has no handler for an EOC or an SOD in the main header: it skips the marker like an unknown one and reads the COD behind it
        // (4 components of 1400 x 1400 with precincts of 2 x 2 samples: 4 GB). A walk that took that EOC or SOD for the end never saw the COD.
        byte[] eocFirst = Files.readAllBytes(new File(regressions, "eoc-before-cod.j2k").toPath());
        byte[] sodFirst = Files.readAllBytes(new File(regressions, "sod-before-cod.j2k").toPath());
        long before = peakKb();
        check(decode(palette, 144, 192) == null, "a JP2 file with a palette");
        for (byte[] hidden : new byte[][] {eocFirst, sodFirst}) {
            check(decode(hidden, 144, 192) == null, "a COD behind an EOC or an SOD of the main header");
            check(decode(jp2(hidden), 144, 192) == null, "a COD behind an EOC or an SOD of the main header, in a JP2 file");
        }
        for (int i = 0; i < crafted.length; i++) {
            check(decode(crafted[i], 144, 192) == null, "crafted codestream " + i);
            check(decode(jp2(crafted[i]), 144, 192) == null, "crafted codestream " + i + " in a JP2 file");
        }
        long grown = peakKb() - before;
        check(grown < 100 * 1024, "the crafted files made the process grow by " + grown / 1024 + " MB");
        // A codestream box that lies about its own length, and boxes that go nowhere, are refused too.
        byte[] lying = jp2(codestream(100, 100, 100, 100, components(3, 1)));
        lying[12 + 20 + 3] = (byte) 200;
        check(decode(lying, 144, 192) == null, "a box longer than the file");
        check(decode(Arrays.copyOf(jp2(codestream(100, 100, 100, 100, components(3, 1))), 40), 144, 192) == null, "a JP2 file with no codestream");
    }

    /**
     * What a small file can ask of the decoder's time: the fuzzer found a kilobyte with 63491 quality layers and 28
     * resolution levels that kept it busy for more than twenty seconds (and hundreds of megabytes). The coding style of a
     * good picture with one number changed is refused too: layers, levels.
     */
    private static void aCodingStyleThatAsksForTooMuchWorkIsRefusedAtOnce() throws Exception {
        byte[] found = Files.readAllBytes(new File(regressions, "timeout-63491-layers-28-levels.j2k").toPath());
        long start = System.nanoTime();
        check(decode(found, 144, 192) == null, "the fuzzer's slow input");
        byte[] picture = file("face.j2k");
        int cod = -1;
        for (int i = 0; i + 14 < picture.length && cod < 0; i++) {
            if (picture[i] == (byte) 0xFF && picture[i + 1] == 0x52) cod = i;
        }
        check(cod > 0, "a COD marker");
        // COD: marker (2), Lcod (2), Scod (1), progression (1), layers (2), colour transform (1), levels (1) ...
        byte[] layers = picture.clone();
        layers[cod + 6] = (byte) 0xFF;
        layers[cod + 7] = (byte) 0xFF;
        check(decode(layers, 144, 192) == null, "65535 layers");
        byte[] fewer = picture.clone();
        fewer[cod + 6] = 0;
        fewer[cod + 7] = 17;
        check(decode(fewer, 144, 192) == null, "17 layers");
        byte[] levels = picture.clone();
        levels[cod + 9] = 28;
        check(decode(levels, 144, 192) == null, "28 levels");
        check((System.nanoTime() - start) / 1_000_000 < 2000, "refused at once, not after a long decode");
        check(decode(picture, 144, 192) != null, "the picture itself is fine");
    }

    private static byte[] concat(byte[]... parts) {
        int total = 0;
        for (byte[] part : parts) total += part.length;
        ByteBuffer out = ByteBuffer.allocate(total);
        for (byte[] part : parts) out.put(part);
        return out.array();
    }

    private static int markerAt(byte[] picture, int marker) {
        return markerAt(picture, marker, 0);
    }

    private static int markerAt(byte[] picture, int marker, int from) {
        for (int i = from; i + 14 < picture.length; i++) {
            if (picture[i] == (byte) 0xFF && picture[i + 1] == (byte) marker) return i;
        }
        throw new AssertionError("no marker " + Integer.toHexString(marker));
    }

    /** The COD segment of [picture] wrapped in a segment of a marker nobody knows (0xFF6F), which OpenJPEG skips by looking for the next marker it knows. */
    private static byte[] withCodHiddenInAnUnknownMarker(byte[] picture) {
        int cod = markerAt(picture, 0x52);
        int length = 2 + ((picture[cod + 2] & 255) << 8 | (picture[cod + 3] & 255));
        byte[] wrapper = {(byte) 0xFF, 0x6F, (byte) ((length + 2) >> 8), (byte) (length + 2)};
        return concat(Arrays.copyOf(picture, cod), wrapper, Arrays.copyOfRange(picture, cod, cod + length), Arrays.copyOfRange(picture, cod + length, picture.length));
    }

    /**
     * What a walk of the marker segments by their lengths cannot see but OpenJPEG reads: a COD inside the segment of an
     * unknown marker (OpenJPEG ignores that segment's length), and a codestream that goes on after the box of a JP2 file
     * that holds it (OpenJPEG reads to the end of the input). Both carried 65535 layers past the checks (OpenJPEG decodes such a picture).
     */
    private static void whatTheWalkOfTheMarkersCannotSeeIsRefused() throws Exception {
        byte[] picture = file("face.j2k");
        int cod = markerAt(picture, 0x52);
        byte[] heavy = picture.clone();
        heavy[cod + 6] = (byte) 0xFF;
        heavy[cod + 7] = (byte) 0xFF;
        check(decode(withCodHiddenInAnUnknownMarker(heavy), 144, 192) == null, "65535 layers in an unknown marker");
        check(decode(withCodHiddenInAnUnknownMarker(file("face.j2k")), 144, 192) == null, "a good COD in an unknown marker (the marker is not on the list)");
        byte[] found = Files.readAllBytes(new File(regressions, "timeout-63491-layers-28-levels.j2k").toPath());
        check(decode(withCodHiddenInAnUnknownMarker(found), 144, 192) == null, "the fuzzer's slow input in an unknown marker");

        // A real JP2 file (face.jp2) whose codestream box is made to end right after SIZ, with 65535 layers in the COD that follows it.
        byte[] jp2File = file("face.jp2");
        int box = -1;
        for (int i = 4; i + 4 < jp2File.length && box < 0; i++) {
            if (jp2File[i] == 'j' && jp2File[i + 1] == 'p' && jp2File[i + 2] == '2' && jp2File[i + 3] == 'c') box = i - 4;
        }
        check(box > 0, "the codestream box of face.jp2");
        int streamStart = box + 8;
        int sizeEnd = 4 + ((jp2File[streamStart + 4] & 255) << 8 | (jp2File[streamStart + 5] & 255));
        int jp2Cod = markerAt(jp2File, 0x52, streamStart);
        jp2File[jp2Cod + 6] = (byte) 0xFF;
        jp2File[jp2Cod + 7] = (byte) 0xFF;
        byte[] early = jp2File.clone();
        int boxLength = 8 + sizeEnd;
        early[box] = (byte) (boxLength >> 24);
        early[box + 1] = (byte) (boxLength >> 16);
        early[box + 2] = (byte) (boxLength >> 8);
        early[box + 3] = (byte) boxLength;
        check(decode(early, 144, 192) == null, "a JP2 file whose codestream box ends after SIZ");
        check(decode(concat(file("face.jp2"), new byte[] {1, 2, 3, 4}), 144, 192) == null, "bytes after the codestream box");
        for (int marker : new int[] {0x5F, 0x50, 0x59, 0x74, 0x75, 0x77, 0x78}) {
            byte[] other = withCodHiddenInAnUnknownMarker(file("face.j2k"));
            other[markerAt(other, 0x6F) + 1] = (byte) marker; // POC, CAP, CPF, MCT, MCC, MCO, CBD: markers of other parts that are not on the list
            check(decode(other, 144, 192) == null, "marker " + Integer.toHexString(marker));
        }
        check(decode(file("face.jp2"), 144, 192) != null, "a good JP2 file still decodes");
        check(decode(file("face.j2k"), 144, 192) != null, "a good codestream still decodes");
    }

    /** One resolution level, none to leave out: OpenJPEG keeps a refused reduction and read outside its table (a crash). */
    private static void aPictureWithOneResolutionLevelIsDecodedWholeAndDoesNotCrash() throws Exception {
        int[] out = decode(file("face-onelevel.jp2"), 144, 192);
        check(out != null && out[0] == 413 && out[1] == 531, "one level: whole size");
        for (int y = 0; y < 531; y += 3) {
            for (int x = 0; x < 413; x += 3) {
                check(out[2 + y * 413 + x] == (reference.getRGB(x, y) | 0xFF000000), "one level, pixel " + x + "," + y);
            }
        }
        // And a second one on the same library after it: nothing is left behind.
        check(decode(file("face.jp2"), 144, 192)[0] == 207, "a picture after it");
    }

    /** The code-block style byte of the first COD marker with the HT bit (0x40) set: the blocks are HTJ2K, which this build does not decode. */
    private static void aCodestreamThatSaysItIsHighThroughputIsRefused() throws Exception {
        byte[] picture = file("face.j2k");
        int cod = -1;
        for (int i = 0; i + 14 < picture.length && cod < 0; i++) {
            if (picture[i] == (byte) 0xFF && picture[i + 1] == 0x52) cod = i;
        }
        check(cod > 0, "a COD marker");
        picture[cod + 12] |= 0x40;
        check(decode(picture, 144, 192) == null, "an HTJ2K codestream");
        check(decode(file("face.j2k"), 144, 192) != null, "the same picture without the bit");
    }

    private static byte[] file(String name) throws Exception {
        return Files.readAllBytes(new File(faces, name).toPath());
    }

    private static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
    }

    private static int[] decode(byte[] picture, int width, int height) {
        return Jpeg2000.decode(picture, width, height);
    }

    private static void losslessPictureComesBackExactly() throws Exception {
        int[] out = decode(file("face.jp2"), 413, 531);
        check(out != null && out[0] == 413 && out[1] == 531, "full size");
        for (int y = 0; y < 531; y++) {
            for (int x = 0; x < 413; x++) {
                check(out[2 + y * 413 + x] == (reference.getRGB(x, y) | 0xFF000000), "pixel " + x + "," + y);
            }
        }
    }

    /** The same rule as Thumbnail.sampleSize in the app: halve while the picture stays at least as large as wanted. */
    private static int expectedSample(int width, int height, int wantedWidth, int wantedHeight) {
        int sample = 1;
        while ((long) wantedWidth * sample * 2 <= width || (long) wantedHeight * sample * 2 <= height) sample *= 2;
        return sample;
    }

    private static void halvedPictureIsTheSizeTheRuleSays() throws Exception {
        for (int[] wanted : new int[][] {{144, 192}, {100, 100}, {60, 60}, {413, 531}, {1000, 1000}}) {
            int sample = expectedSample(413, 531, wanted[0], wanted[1]);
            int[] out = decode(file("face.jp2"), wanted[0], wanted[1]);
            check(out != null, "decoded " + Arrays.toString(wanted));
            check(out[0] == (413 + sample - 1) / sample && out[1] == (531 + sample - 1) / sample,
                    "size " + out[0] + "x" + out[1] + " for wanted " + Arrays.toString(wanted) + " (sample " + sample + ")");
        }
        int[] out = decode(file("face.jp2"), 144, 192);
        check(meanDifference(out, 2) < 8, "the halved picture looks like the picture");
    }

    private static void lossyCodestreamIsClose() throws Exception {
        int[] out = decode(file("face.j2k"), 144, 192);
        check(out != null && out[0] == 207 && out[1] == 266, "codestream size");
        check(meanDifference(out, 2) < 12, "the lossy picture looks like the picture");
        int[] full = decode(file("face.j2k"), 413, 531);
        check(meanDifference(full, 1) < 6, "the lossy picture at full size looks like the picture");
    }

    /** Mean absolute difference per channel to the reference, scaled down by [factor] with a box filter. */
    private static double meanDifference(int[] out, int factor) {
        int width = out[0], height = out[1];
        long sum = 0;
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                int[] mean = new int[3];
                int count = 0;
                for (int dy = 0; dy < factor; dy++) {
                    for (int dx = 0; dx < factor; dx++) {
                        int rx = Math.min(x * factor + dx, 412), ry = Math.min(y * factor + dy, 530);
                        int rgb = reference.getRGB(rx, ry);
                        mean[0] += rgb >> 16 & 255;
                        mean[1] += rgb >> 8 & 255;
                        mean[2] += rgb & 255;
                        count++;
                    }
                }
                int pixel = out[2 + y * width + x];
                sum += Math.abs(mean[0] / count - (pixel >> 16 & 255)) + Math.abs(mean[1] / count - (pixel >> 8 & 255))
                        + Math.abs(mean[2] / count - (pixel & 255));
            }
        }
        return sum / (3.0 * width * height);
    }

    private static void greyPictureHasEqualChannels() throws Exception {
        int[] out = decode(file("face-grey.jp2"), 413, 531);
        check(out != null && out[0] == 413 && out[1] == 531, "grey size");
        for (int y = 0; y < 531; y += 7) {
            for (int x = 0; x < 413; x += 5) {
                int pixel = out[2 + y * 413 + x];
                int rgb = reference.getRGB(x, y);
                int luma = (299 * (rgb >> 16 & 255) + 587 * (rgb >> 8 & 255) + 114 * (rgb & 255)) / 1000;
                check((pixel >> 16 & 255) == (pixel >> 8 & 255) && (pixel >> 8 & 255) == (pixel & 255), "grey pixel");
                check(Math.abs((pixel & 255) - luma) <= 1, "grey value " + (pixel & 255) + " for luma " + luma);
            }
        }
    }

    /** A JP2 that says its colours are sYCC (the colour box's enumerated space 18 instead of sRGB's 16) is converted. */
    private static void yccPictureIsConverted() throws Exception {
        byte[] picture = file("face.jp2");
        int colr = -1;
        for (int i = 0; i + 15 < picture.length && colr < 0; i++) {
            if (picture[i] == 'c' && picture[i + 1] == 'o' && picture[i + 2] == 'l' && picture[i + 3] == 'r') colr = i;
        }
        check(colr > 0 && picture[colr + 4] == 1 && picture[colr + 10] == 16, "the colour box of the picture is sRGB");
        picture[colr + 10] = 18;
        int[] out = decode(picture, 413, 531);
        check(out != null, "decoded as sYCC");
        for (int y = 0; y < 531; y += 11) {
            for (int x = 0; x < 413; x += 9) {
                int rgb = reference.getRGB(x, y);
                double luma = rgb >> 16 & 255, blue = (rgb >> 8 & 255) - 128, red = (rgb & 255) - 128;
                int[] want = {clamp(luma + 1.402 * red), clamp(luma - 0.344136 * blue - 0.714136 * red), clamp(luma + 1.772 * blue)};
                int pixel = out[2 + y * 413 + x];
                check(Math.abs((pixel >> 16 & 255) - want[0]) <= 1 && Math.abs((pixel >> 8 & 255) - want[1]) <= 1
                        && Math.abs((pixel & 255) - want[2]) <= 1, "sYCC pixel " + x + "," + y);
            }
        }
    }

    private static int clamp(double value) {
        return (int) Math.max(0, Math.min(255, value + 0.5));
    }

    private static void refusesWhatIsNotAPicture() throws Exception {
        check(decode(new byte[0], 144, 192) == null, "empty");
        check(decode(file("face.jpg"), 144, 192) == null, "a JPEG is not JPEG 2000");
        check(decode(new byte[5000], 144, 192) == null, "zeros");
        check(decode(new byte[2 << 20], 144, 192) == null, "more than a megabyte");
        check(decode(null, 144, 192) == null, "null");
        check(decode(file("face.jp2"), 0, 192) == null, "no wanted width");
        check(decode(file("face.jp2"), 144, 100000) == null, "absurd wanted height");

        byte[] huge = file("face.j2k");
        // Xsiz and Ysiz of the codestream's SIZ marker (after FF4F FF51, Lsiz, Rsiz): 100000 x 100000 pixels.
        for (int offset : new int[] {8, 12}) {
            huge[offset] = 0;
            huge[offset + 1] = 1;
            huge[offset + 2] = (byte) 0x86;
            huge[offset + 3] = (byte) 0xA0;
        }
        check(decode(huge, 144, 192) == null, "a picture that says it is 100000 pixels wide");
    }

    /** Cut short and with bytes flipped, a picture may decode to something or to nothing, but must never crash. */
    private static void survivesDamagedPictures() throws Exception {
        Random random = new Random(7);
        for (String name : new String[] {"face.jp2", "face.j2k", "face-grey.jp2", "face-onelevel.jp2"}) {
            byte[] original = file(name);
            for (int round = 0; round < 150; round++) {
                byte[] damaged = Arrays.copyOf(original, round % 3 == 0 ? 200 + random.nextInt(original.length - 200) : original.length);
                for (int flips = 1 + random.nextInt(8); flips > 0; flips--) {
                    damaged[random.nextInt(damaged.length)] ^= (byte) (1 << random.nextInt(8));
                }
                int[] out = decode(damaged, 144, 192);
                if (out != null) check(out.length == 2 + out[0] * out[1], "a decoded picture is as large as it says");
            }
        }
    }
}

package org.smartsocialcontracts.passportproof.jp2;

/**
 * Decodes a JPEG 2000 picture (a JP2 file or a bare codestream) with OpenJPEG, built from source into libippjp2.so
 * (app/openjpeg). The library reads from memory only: it opens no file and no connection and logs nothing.
 */
public final class Jpeg2000 {
    private Jpeg2000() {}

    /** Why a loading failure is not caught: without the library the app is not what was built, and says so. */
    static {
        System.loadLibrary("ippjp2");
    }

    /**
     * Decodes [picture] at the smallest scale (the full size halved as often as the codestream allows) that still has at
     * least [wantedWidth] by [wantedHeight] pixels in the direction that limits it, which keeps the memory small.
     *
     * @return {width, height, pixel 0, pixel 1, ...} with the pixels as 0xAARRGGBB, row by row; null if the bytes are
     *         not a JPEG 2000 picture this decoder accepts (too large, not 8-bit-like grey or colour, damaged).
     */
    public static native int[] decode(byte[] picture, int wantedWidth, int wantedHeight);
}

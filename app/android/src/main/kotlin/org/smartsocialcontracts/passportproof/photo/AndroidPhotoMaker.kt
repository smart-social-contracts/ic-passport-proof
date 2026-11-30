package org.smartsocialcontracts.passportproof.photo

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import org.smartsocialcontracts.passportproof.core.photo.FaceImage
import org.smartsocialcontracts.passportproof.core.photo.FaceImageFormat
import org.smartsocialcontracts.passportproof.core.photo.PhotoMaker
import org.smartsocialcontracts.passportproof.core.photo.Thumbnail
import org.smartsocialcontracts.passportproof.jp2.Jpeg2000
import java.io.ByteArrayOutputStream

/**
 * The small picture of a passport's photo (R9, the maintainer's decision of 29 Nov 2026): the face image is found in
 * EF.DG2, decoded in memory (the framework's decoder for JPEG, OpenJPEG for JPEG 2000, at the smallest scale that still
 * gives [Thumbnail]'s size, which also keeps the memory small), scaled to that size and encoded again as a plain JPEG.
 * Nothing is written anywhere, and nothing of the original file, its metadata included, is in what comes out.
 */
class AndroidPhotoMaker : PhotoMaker {
    override fun thumbnail(dg2: ByteArray): ByteArray? {
        val face = FaceImage.of(dg2) ?: return null
        return try {
            val picture = when (face.format) {
                FaceImageFormat.JPEG -> decodeJpeg(face.bytes)
                FaceImageFormat.JPEG2000 -> decodeJpeg2000(face.bytes)
            } ?: return null
            try {
                encode(picture)
            } finally {
                picture.recycle()
            }
        } catch (e: RuntimeException) {
            null // a picture the decoder cannot read is no picture
        } catch (e: OutOfMemoryError) {
            null // nor is one the phone has no room to decode; the app goes on
        }
    }

    private fun decodeJpeg(bytes: ByteArray): Bitmap? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        // A picture that is not the JPEG it says it is, or one that promises more pixels than a face ever has, is not decoded.
        if (bounds.outMimeType != "image/jpeg" || bounds.outWidth < 1 || bounds.outHeight < 1) return null
        if (bounds.outWidth.toLong() * bounds.outHeight > Thumbnail.MAX_PIXELS) return null
        val options = BitmapFactory.Options().apply { inSampleSize = Thumbnail.sampleSize(bounds.outWidth, bounds.outHeight) }
        return BitmapFactory.decodeByteArray(bytes, 0, bytes.size, options)
    }

    private fun decodeJpeg2000(bytes: ByteArray): Bitmap? {
        // {width, height, pixel 0, pixel 1, ...}: the library has already refused what is too large.
        val decoded = Jpeg2000.decode(bytes, Thumbnail.MAX_WIDTH, Thumbnail.MAX_HEIGHT) ?: return null
        return Bitmap.createBitmap(decoded, 2, decoded[0], decoded[0], decoded[1], Bitmap.Config.ARGB_8888)
    }

    private fun encode(picture: Bitmap): ByteArray? {
        val (width, height) = Thumbnail.fit(picture.width, picture.height)
        val scaled = if (width == picture.width && height == picture.height) picture else Bitmap.createScaledBitmap(picture, width, height, true)
        return try {
            val out = ByteArrayOutputStream()
            if (scaled.compress(Bitmap.CompressFormat.JPEG, Thumbnail.JPEG_QUALITY, out)) out.toByteArray() else null
        } finally {
            if (scaled !== picture) scaled.recycle()
        }
    }
}

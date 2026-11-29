package org.smartsocialcontracts.passportproof.ocr

import android.content.Context
import com.googlecode.tesseract.android.TessBaseAPI
import org.smartsocialcontracts.passportproof.core.mrz.GrayImage
import java.io.File
import java.io.IOException
import java.security.MessageDigest

/**
 * Reads the text of a machine readable zone with Tesseract and Leptonica, built from source with the NDK
 * (`:tesseract`), and the MRZ language data of Doubango's tesseractMRZ, pinned by SHA-256 (tools/fetch-tesseract.sh,
 * docs/design/mrz-ocr.md). Everything runs on the phone; the frame is never stored or sent (R1, R2).
 * Not thread safe: use it from one thread, and [close] it.
 */
class TesseractMrzOcr(context: Context) : AutoCloseable {
    private val api = TessBaseAPI()

    init {
        val home = File(context.filesDir, "tesseract")
        val tessdata = File(home, "tessdata").apply { mkdirs() }
        val data = File(tessdata, "mrz.traineddata")
        if (!data.isFile || sha256(data.readBytes()) != DATA_SHA256) {
            val bytes = context.assets.open("tessdata/mrz.traineddata").use { it.readBytes() }
            if (sha256(bytes) != DATA_SHA256) throw IOException("The MRZ language data in this build is not the pinned file")
            data.writeBytes(bytes)
        }
        if (!api.init(home.absolutePath, LANGUAGE)) throw IOException("Tesseract could not load the MRZ language data")
        api.setPageSegMode(TessBaseAPI.PageSegMode.PSM_SINGLE_BLOCK)
        // The zone has these characters and no others; the filler is "<".
        api.setVariable(TessBaseAPI.VAR_CHAR_WHITELIST, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<")
    }

    /** The text Tesseract reads in the band, line by line. */
    fun recognize(image: GrayImage): String {
        api.setImage(image.pixels, image.width, image.height, 1, image.width)
        return api.getUTF8Text().orEmpty()
    }

    override fun close() = api.recycle()

    private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    companion object {
        const val LANGUAGE = "mrz"

        /** tessdata_best/mrz.traineddata of DoubangoTelecom/tesseractMRZ at commit 1e7adfec; see tools/fetch-tesseract.sh. */
        const val DATA_SHA256 = "e44f5b7a6bdd3f382ef3bfa84ee0057f5897946a84a094c26910e0a124f3a9bd"
    }
}

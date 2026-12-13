package org.smartsocialcontracts.passportproof.policy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * R1, R9: where the holder's photo may go. It is made from DG2 in memory, kept only in the sealed record of My documents
 * and shown only in My documents. These tests read the shipped code, so that a change that logs it, saves it, copies it or
 * hands it to something new has to change a test, where a reviewer sees it.
 */
class PhotoPolicyTest {
    private val code = Regex("""\.(kt|java|c)$""")

    private fun sources(): List<File> = Project.shippedFiles().filter { code.containsMatchIn(it.name) }

    /** The files that make, decode or hold the photo: all of the picture code, wherever it sits. */
    private fun photoCode(): List<File> = sources().filter { file ->
        file.path.contains("/photo/") || file.path.contains("/jp2/") || file.name == "jpeg2000.c" || file.name in setOf("RememberedDocument.kt", "Documents.kt")
    }

    private fun offenders(files: List<File>, forbidden: Regex) =
        files.filter { forbidden.containsMatchIn(it.readText()) }.map { it.name }

    @Test
    fun theAppWritesNoLogLines() {
        val logging = Regex("""android\.util\.Log\b|\bLog\.[diewv]\(|\bprintln\(|\bprint\(|printStackTrace|System\.(out|err)\b|__android_log|\bfprintf\(|\bprintf\(""")
        assertEquals(emptyList<String>(), offenders(sources(), logging))
    }

    @Test
    fun thePictureCodeOpensNoFileAndNoConnectionAndUsesNeitherTheClipboardNorACache() {
        val inKotlinAndJava = Regex(
            """FileOutputStream|FileInputStream|FileWriter|RandomAccessFile|openFileOutput|\bFiles\.|\bFile\(|cacheDir|getCacheDir|externalCacheDir|""" +
                """MediaStore|ContentResolver|ClipData|ClipboardManager|setPrimaryClip|SharedPreferences|openConnection|Socket\(|HttpClient|WebView""",
        )
        val inC = Regex("""\bfopen\b|\bfreopen\b|\bsocket\b|\bconnect\b|\bopen\b|\bopenat\b|\bwrite\b|\bsystem\b|\bdlopen\b|\bgetenv\b|<stdio\.h>""")
        val (c, others) = photoCode().partition { it.extension == "c" }
        assertEquals(emptyList<String>(), offenders(others, inKotlinAndJava))
        assertEquals(emptyList<String>(), offenders(c, inC))
    }

    /**
     * What may name the photo: the record that holds it and the list that makes it, the code that decodes it, the screens
     * that show it (My documents and nothing else), and the activity that connects them. A file that is not on this list
     * and mentions it is a new place for a photo to go.
     */
    @Test
    fun onlyTheKnownPlacesMentionThePhoto() {
        val mentions = Regex("""\.photo\b|\bphoto\s*=|PhotoOutcome|PhotoMaker|PhotoRead|FaceImage|\.dg2\b|Thumbnail""")
        val code = sources().filter { it.extension != "c" }
        val allowed = setOf(
            "RememberedDocument.kt", "Documents.kt", "ChipData.kt", "ChipChecks.kt", "ChipReader.kt", "NfcChipReader.kt", "JmrtdChipReader.kt",
            "FaceImage.kt", "FacePhotos.kt", "Thumbnail.kt", "PhotoMaker.kt", "AndroidPhotoMaker.kt", "Ui.kt", "KeptScreens.kt", "PassportScreens.kt", "MainActivity.kt", "NfcScan.kt",
        )
        val found = code.filter { mentions.containsMatchIn(it.readText()) }.map { it.name }.toSet()
        assertEquals("a file that mentions the photo is not on the list of places that may", emptySet<String>(), found - allowed)
    }

    /** The decoder is reached by one way, which checks the file's hash first: FacePhotos. Whoever else wants it fails here. */
    @Test
    fun aFileReachesADecoderOnlyThroughFacePhotos() {
        fun callers(pattern: Regex) = sources().filter { it.extension == "kt" && pattern.containsMatchIn(it.readText()) }.map { it.name }.sorted()
        assertEquals("the PhotoMaker is called by FacePhotos only", listOf("FacePhotos.kt"), callers(Regex("""maker\.thumbnail\(""")))
        assertEquals("the JPEG 2000 library is called by AndroidPhotoMaker only", listOf("AndroidPhotoMaker.kt"), callers(Regex("""Jpeg2000\.decode\(""")))
        assertEquals("the PhotoMaker is made in the activity, for FacePhotos", listOf("MainActivity.kt"), callers(Regex("""AndroidPhotoMaker\(\)""")))
    }

    @Test
    fun theTechnicalDetailsAndTheClipboardNeverTouchThePhoto() {
        // The app copies two texts to the clipboard: "Copy technical details", made by TechnicalDetails, which reads the
        // algorithms of the document and no data group, and the Version screen's BuildDetails, which knows no document.
        val clipboard = sources().filter { it.readText().contains("setPrimaryClip") }.map { it.name }
        assertEquals(listOf("MainActivity.kt"), clipboard)
        val details = sources().single { it.name == "TechnicalDetails.kt" }.readText()
        assertTrue("TechnicalDetails must not read DG2 or the photo", !Regex("""\.photo\b|\.dg2\b|PhotoOutcome|DG2""").containsMatchIn(details.replace(Regex("""//.*|/\*[\s\S]*?\*/"""), "")))
    }
}

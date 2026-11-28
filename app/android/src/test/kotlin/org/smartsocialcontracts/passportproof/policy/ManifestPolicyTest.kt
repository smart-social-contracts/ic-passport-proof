package org.smartsocialcontracts.passportproof.policy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/** R7: NFC, INTERNET and CAMERA, and nothing else. R1: no backups. */
class ManifestPolicyTest {
    private val androidNs = "http://schemas.android.com/apk/res/android"
    private val manifest = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
        .newDocumentBuilder().parse(File(Project.appDir, "android/src/main/AndroidManifest.xml")).documentElement

    @Test
    fun requestsOnlyNfcInternetAndCamera() {
        val nodes = manifest.getElementsByTagName("uses-permission")
        val names = (0 until nodes.length).map { (nodes.item(it) as org.w3c.dom.Element).getAttributeNS(androidNs, "name") }
        assertEquals(
            listOf("android.permission.CAMERA", "android.permission.INTERNET", "android.permission.NFC"),
            names.sorted(),
        )
    }

    @Test
    fun cameraIsOptional() {
        val features = manifest.getElementsByTagName("uses-feature")
        val camera = (0 until features.length).map { features.item(it) as org.w3c.dom.Element }
            .single { it.getAttributeNS(androidNs, "name") == "android.hardware.camera" }
        assertEquals("false", camera.getAttributeNS(androidNs, "required"))
    }

    @Test
    fun disablesBackupAndCleartext() {
        val app = manifest.getElementsByTagName("application").item(0) as org.w3c.dom.Element
        assertEquals("false", app.getAttributeNS(androidNs, "allowBackup"))
        assertEquals("false", app.getAttributeNS(androidNs, "usesCleartextTraffic"))
        assertTrue(app.getAttributeNS(androidNs, "networkSecurityConfig").isNotEmpty())
    }

    @Test
    fun declaresNoServicesReceiversOrProviders() {
        for (tag in listOf("service", "receiver", "provider")) {
            assertEquals("<$tag> in the manifest", 0, manifest.getElementsByTagName(tag).length)
        }
    }
}

package org.smartsocialcontracts.passportproof.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.policy.Project
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Every sentence the app shows is in res/values/strings.xml, and every translation has all of them with the same
 * placeholders. A sentence written into the code would stay English for everyone; these tests fail on one.
 */
class WordsInResourcesTest {
    private val android = File(Project.appDir, "android/src/main")
    private val languages = listOf("de", "es", "fr", "it", "nl", "pt")

    /** The strings of a values folder that are to be translated, by name. */
    private fun strings(folder: String): Map<String, String> {
        val nodes = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(File(android, "res/$folder/strings.xml")).getElementsByTagName("string")
        return (0 until nodes.length).map { nodes.item(it) as org.w3c.dom.Element }
            .filter { it.getAttribute("translatable") != "false" }
            .associate { it.getAttribute("name") to it.textContent }
    }

    private fun placeholders(text: String) = Regex("""%(\d+\$)?[ds]""").findAll(text).map { it.value }.sorted().toList()

    @Test
    fun noSentenceIsWrittenIntoTheCode() {
        // Two words in a row inside quotes are a sentence. What a developer reads in a stack trace (require, check, an
        // IOException of the app's own files) is not for the user and stays where it is.
        val sentence = Regex(""""[^"\n]*[A-Za-z]{2,} [A-Za-z]{2,}[^"\n]*"""")
        val forDevelopers = listOf("require(", "check(", "error(", "IOException(", "@Suppress")
        val found = File(android, "kotlin").walkTopDown().filter { it.extension == "kt" }.flatMap { file ->
            file.readLines().mapIndexedNotNull { i, line ->
                val code = line.substringBefore("//").trim()
                val comment = code.startsWith("*") || code.startsWith("/*")
                if (!comment && sentence.containsMatchIn(code) && forDevelopers.none { it in code }) "${file.name}:${i + 1}: $code" else null
            }
        }.toList()
        assertEquals("Sentences in the code instead of in res/values/strings.xml", emptyList<String>(), found)
    }

    @Test
    fun everyTranslationHasEverySentenceAndNoOther() {
        val english = strings("values")
        assertTrue(english.size > 100)
        for (language in languages) {
            val translated = strings("values-$language")
            assertEquals("missing in $language", emptySet<String>(), english.keys - translated.keys)
            assertEquals("only in $language", emptySet<String>(), translated.keys - english.keys)
            assertTrue("empty in $language", translated.values.none { it.isBlank() })
        }
    }

    @Test
    fun everyTranslationKeepsThePlaceholders() {
        val english = strings("values")
        for (language in languages) for ((name, text) in strings("values-$language")) {
            assertEquals("$name in $language", placeholders(english.getValue(name)), placeholders(text))
        }
    }

    @Test
    fun everyTranslationIsOneOfItsOwn() {
        // A file copied from the English one, or from another language, would pass the tests above.
        val all = (listOf("values") + languages.map { "values-$it" }).map { strings(it).getValue("home_headline") }
        assertEquals(all.size, all.toSet().size)
    }
}

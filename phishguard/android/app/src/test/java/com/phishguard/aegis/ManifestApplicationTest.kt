package com.phishguard.aegis

import org.junit.Assert.assertNotNull
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

/**
 * Regression guard for the M13/M14 launch crash: the manifest's
 * `android:name` on <application> must resolve to a real Kotlin
 * `Application` class. The build system does NOT validate this — a
 * spelling mismatch ships a guaranteed first-launch ClassNotFoundException.
 */
class ManifestApplicationTest {

    private fun projectFile(vararg parts: String): File {
        // Unit tests may run with the module dir or repo root as cwd.
        val rel = parts.joinToString(File.separator)
        val candidates = listOf(File(rel), File("app${File.separator}$rel"))
        for (c in candidates) if (c.exists()) return c
        fail("Cannot locate $rel from test working dir")
        throw AssertionError("unreachable")
    }

    private fun manifest(): String =
        projectFile("src", "main", "AndroidManifest.xml").readText()

    private fun declaredApplicationClass(): String {
        val m = Regex("<application[^>]*?android:name=\"([^\"]+)\"").find(manifest())
        val name = m?.groupValues?.get(1)
        if (name == null) fail("<application> must declare android:name")
        return name!!
    }

    @Test
    fun `manifest declares an application class`() {
        declaredApplicationClass()
    }

    @Test
    fun `manifest application class exists as a Kotlin Application subclass`() {
        val declared = declaredApplicationClass()
        val stripped = declared.removePrefix(".")
        val simpleName = stripped.substringAfterLast('.')
        val pkg = stripped.substringBeforeLast('.', "")

        // The class must be declared in the expected package and extend Application.
        val srcRoot = projectFile("src", "main", "java")
        val decl = srcRoot.walkTopDown()
            .filter { it.extension == "kt" }
            .firstOrNull { f ->
                val text = f.readText()
                Regex("\\bclass\\s+$simpleName\\b[^{]*:\\s*[^\\n{]*Application\\b")
                    .containsMatchIn(text) &&
                    (pkg.isEmpty() || text.contains("package $pkg"))
            }
        assertNotNull(
            "Manifest declares '$declared' but no `class $simpleName ... : Application` " +
                "exists under package '${pkg.ifEmpty { "<root>" }}'. " +
                "This is the M13/M14 launch-crash pattern.",
            decl,
        )
    }
}

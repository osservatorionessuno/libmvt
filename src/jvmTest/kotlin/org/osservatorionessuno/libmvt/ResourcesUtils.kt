package org.osservatorionessuno.libmvt

import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.io.InputStream
import java.io.File

object ResourcesUtils {

    @JvmStatic
    @Throws(IOException::class)
    fun readResourceBytes(name: String): ByteArray {
        val path: Path = Paths.get("src", "jvmTest", "resources", name)
        val bytes = Files.readAllBytes(path)
        return bytes
    }

    @JvmStatic
    @Throws(IOException::class)
    fun readResource(name: String): InputStream {
        val path: Path = Paths.get("src", "jvmTest", "resources", name)
        return Files.newInputStream(path)
    }

    @JvmStatic
    @Throws(IOException::class)
    fun readResourceString(name: String): String {
        val path: Path = Paths.get("src", "jvmTest", "resources", name)
        return Files.readString(path, StandardCharsets.UTF_8)
    }

    @JvmStatic
    @Throws(IOException::class)
    fun readResourceFile(name: String): File {
        val path: Path = Paths.get("src", "jvmTest", "resources", name)
        return path.toFile()
    }
}


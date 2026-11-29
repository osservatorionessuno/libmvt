package org.osservatorionessuno.libmvt.ios.sysdiagnose

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.osservatorionessuno.libmvt.common.EmptyStringResolver
import org.osservatorionessuno.libmvt.common.Indicators
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType
import java.io.File
import java.nio.file.Path
import java.util.zip.GZIPOutputStream
import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream

class SysdiagnoseRunnerTest {

    @TempDir
    lateinit var temp: Path

    @Test
    fun analyzesShutdownLogAndMatchesProcessIoc() {
        val root = temp.resolve("sd").toFile()
        val log = File(root, "diagnostics/shutdown.log")
        log.parentFile.mkdirs()
        log.writeText(
            """
            remaining client pid: 42 ( /usr/libexec/evilagent )
            SIGTERM: [1700000000]
            """.trimIndent(),
        )

        val indicators = Indicators().apply {
            addKeyword(IndicatorType.PROCESS, "evilagent", "test-family")
        }
        val runner = SysdiagnoseRunner(EmptyStringResolver()).apply {
            setIndicators(indicators)
        }

        val results = runner.analyzeDirectory(root)
        assertTrue(results.keys.any { it.endsWith("shutdown.log") })
        val detections = results.values.flatMap { it.detected }
        assertEquals(1, detections.size)
        assertTrue(detections[0].value.contains("evilagent"))
    }

    @Test
    fun analyzesTarGzFileByFile() {
        val archive = temp.resolve("sysdiagnose.tar.gz").toFile()
        val content = """
            remaining client pid: 42 ( /usr/libexec/evilagent )
            SIGTERM: [1700000000]
        """.trimIndent().toByteArray()
        GZIPOutputStream(archive.outputStream()).use { gz ->
            TarArchiveOutputStream(gz).use { tar ->
                val entry = TarArchiveEntry("diagnostics/shutdown.log").apply {
                    size = content.size.toLong()
                }
                tar.putArchiveEntry(entry)
                tar.write(content)
                tar.closeArchiveEntry()
                tar.finish()
            }
        }

        val indicators = Indicators().apply {
            addKeyword(IndicatorType.PROCESS, "evilagent", "test-family")
        }
        val runner = SysdiagnoseRunner(EmptyStringResolver()).apply {
            setIndicators(indicators)
        }

        val results = runner.analyzeTarGz(archive)
        assertTrue(results.keys.any { it.endsWith("shutdown.log") })
        val detections = results.values.flatMap { it.detected }
        assertEquals(1, detections.size)
        assertTrue(detections[0].value.contains("evilagent"))
    }
}

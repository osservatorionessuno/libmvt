package org.osservatorionessuno

import kotlinx.cli.ArgParser
import kotlinx.cli.ArgType
import kotlinx.cli.default
import kotlinx.cli.optional
import org.osservatorionessuno.libmvt.common.logging.LogUtils
import java.nio.file.Path
import java.nio.file.Paths

object CliArgs {

    private const val PROGRAM_NAME: String = BuildInfo.NAME
    private const val VERSION: String = BuildInfo.VERSION

    internal fun defaultIndicatorsDir(): Path =
        Paths.get(System.getProperty("user.home")).resolve(".mvt").resolve("iocs").normalize()

    internal fun resolveIndicatorsPath(pathOption: String?): Path {
        if (pathOption.isNullOrBlank()) return defaultIndicatorsDir()
        val t = pathOption.trim()
        val home = Paths.get(System.getProperty("user.home"))
        val raw = when {
            t == "~" -> home
            t.startsWith("~/") -> home.resolve(t.removePrefix("~/"))
            t.startsWith("~\\") -> home.resolve(t.removePrefix("~\\"))
            else -> Paths.get(t)
        }
        return raw.normalize()
    }

    data class CliOptions(
        val indicatorsDir: Path,
        val inputPath: String?,
        val updateIndicators: Boolean,
        val json: Boolean,
        val pretty: Boolean,
        val showVersion: Boolean,
        val analyzeAPK: Boolean,
        val sysdiagnose: Boolean,
    )

    class CliException(message: String) : RuntimeException(message)

    fun parseArgs(args: Array<String>): CliOptions {
        val parser = ArgParser(PROGRAM_NAME)

        val indicatorsDir by parser.option(
            ArgType.String,
            shortName = "i",
            fullName = "indicators",
            description = "Directory with .json/.stix2 indicator files (default: ~/.mvt/iocs)",
        )

        val updateIndicators by parser.option(
            ArgType.Boolean,
            shortName = "u",
            fullName = "update-indicators",
            description = "Update indicators from the remote repository",
        ).default(false)

        val verbose by parser.option(
            ArgType.Boolean,
            shortName = "v",
            fullName = "verbose",
            description = "Print DEBUG-level logs",
        ).default(false)

        val json by parser.option(
            ArgType.Boolean,
            shortName = "j",
            fullName = "json",
            description = "Print results in JSON format",
        ).default(false)

        val pretty by parser.option(
            ArgType.Boolean,
            shortName = "p",
            fullName = "pretty",
            description = "Pretty-print JSON output",
        ).default(true)

        val showVersion by parser.option(
            ArgType.Boolean,
            shortName = "V",
            fullName = "version",
            description = "Print version and exit",
        ).default(false)

        val analyzeAPK by parser.option(
            ArgType.Boolean,
            shortName = "a",
            fullName = "analyze-apk",
            description = "Analyze an APK file",
        ).default(false)

        val sysdiagnose by parser.option(
            ArgType.Boolean,
            shortName = "s",
            fullName = "sysdiagnose",
            description = "Parse an iOS sysdiagnose directory or .tar.gz/.tgz archive",
        ).default(false)

        val inputPathArg by parser.argument(
            ArgType.String,
            description = "AndroidQF directory/.zip, APK, or sysdiagnose directory/.tar.gz",
        ).optional()

        try {
            parser.parse(args)
        } catch (e: Exception) {
            throw CliException(e.message ?: "Invalid command-line arguments")
        }

        LogUtils.setDebugEnabled(verbose)

        if (showVersion) {
            println("$PROGRAM_NAME $VERSION")
            kotlin.system.exitProcess(0)
        }

        if (analyzeAPK && sysdiagnose) {
            throw CliException("Use only one of --analyze-apk or --sysdiagnose")
        }

        return CliOptions(
            indicatorsDir = resolveIndicatorsPath(indicatorsDir),
            updateIndicators = updateIndicators,
            inputPath = inputPathArg,
            json = json,
            pretty = pretty,
            showVersion = showVersion,
            analyzeAPK = analyzeAPK,
            sysdiagnose = sysdiagnose,
        )
    }
}

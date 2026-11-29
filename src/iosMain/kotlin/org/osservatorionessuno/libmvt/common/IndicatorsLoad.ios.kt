package org.osservatorionessuno.libmvt.common

/**
 * Native does not load STIX from disk (no network, parse-only host injects IOCs).
 * Hosts should [Indicators.addKeyword] or build indicators on JVM and pass them in.
 */
internal actual fun platformLoadIndicatorsFromDirectory(target: Indicators, dir: Any) {
    throw UnsupportedOperationException(
        "Indicators.loadFromDirectory is not available on Kotlin/Native; " +
            "inject indicators via addKeyword or load on the JVM host",
    )
}

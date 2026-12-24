package org.osservatorionessuno.libmvt.common

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.osservatorionessuno.libmvt.common.UrlShorteners.isShortened

class UrlShortenersTest {

    @Test
    fun detectsShortenedUrls() {
        val cases = listOf(
            "bit.ly/path" to true,
            "google.com/path" to false,
            "www.goo.gl/maps/path" to false,
            "google.com/p a t h" to false,
            "https://www.w3t.org/path" to true,
            "https://WWW.BIT.LY/path" to true,
            "https://goo.gl/path" to true,
            "https://notbit.ly/path" to false,
        )

        for ((url, expected) in cases) {
            assertEquals(expected, isShortened(url), url)
        }
    }
}
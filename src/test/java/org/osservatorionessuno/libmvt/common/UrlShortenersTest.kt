package org.osservatorionessuno.libmvt.common

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.osservatorionessuno.libmvt.common.UrlShorteners.isShortened

class UrlShortenersTest {

    @Test
    fun detectsShortenedUrls() {
        val cases = listOf(
            "bit.ly/path" to true,
            "bit.ly" to true,
            "google.com/path" to false,
            "www.goo.gl/maps/path" to false,
            "https://goo.gl/maps/path" to false,
            "https://goo.gl/maps" to true,
            "https://goo.gl/mapsx" to true,
            "https://goo.gl/x?next=/maps/" to true,
            "google.com/p a t h" to false,
            "https://www.w3t.org/path" to true,
            "https://WWW.BIT.LY/path" to true,
            "https://goo.gl/path" to true,
            "https://notbit.ly/path" to false,
            "https://bit.ly.evil.com/path" to false,
            // URLs with characters java.net.URI rejects must still be recognised.
            "https://bit.ly/a b" to true,
            "https://bit.ly/<x>" to true,
            "https://bit.ly/|x" to true,
            // Port, credentials and scheme-less forms.
            "https://bit.ly:443/x" to true,
            "https://user:pw@bit.ly/x" to true,
            "//bit.ly/x" to true,
            "ftp://bit.ly/x" to true,
            // Not a host urlparse-like parsing can make sense of.
            "https:///path" to false,
            "" to false,
            "https://" to false,
        )

        for ((url, expected) in cases) {
            assertEquals(expected, isShortened(url), url)
        }
    }
}

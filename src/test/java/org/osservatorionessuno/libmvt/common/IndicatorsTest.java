package org.osservatorionessuno.libmvt.common;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.stream.Stream;

import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType;

import static org.junit.jupiter.api.Assertions.*;
import static org.osservatorionessuno.libmvt.common.Indicators.IndicatorType.*;

public class IndicatorsTest {

    private static final String SHA256 =
            "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
    private static final String SHA1 = "aabbccddeeff00112233445566778899aabbccdd";
    private static final String MD5 = "aabbccddeeff00112233445566778899";

    private static final String NDJSON_BUNDLE =
            "{\"id\":\"bundle--test\",\"objects\":[\n"
            + "{\"id\":\"indicator--1\",\"pattern\":\"[domain-name:value = 'evil.example']\",\"type\":\"indicator\"},\n"
            + "{\"id\":\"indicator--2\",\"pattern\":\"[file:name = 'implant.apk']\",\"type\":\"indicator\"}\n"
            + "],\"type\":\"bundle\"}\n";

    private static final String PRETTY_BUNDLE =
            "{\n"
            + "  \"id\": \"bundle--test\",\n"
            + "  \"type\": \"bundle\",\n"
            + "  \"objects\": [\n"
            + "    {\n"
            + "      \"id\": \"indicator--1\",\n"
            + "      \"type\": \"indicator\",\n"
            + "      \"pattern\": \"[domain-name:value = 'evil.example']\"\n"
            + "    }\n"
            + "  ]\n"
            + "}\n";

    private Indicators load(String name, String content) throws Exception {
        Path dir = Files.createTempDirectory("mvt-indicators");
        Files.write(dir.resolve(name), content.getBytes(StandardCharsets.UTF_8));
        Indicators indicators = new Indicators();
        indicators.loadFromDirectory(dir.toFile());
        return indicators;
    }

    @Test
    public void loadsLinePerObjectBundle() throws Exception {
        // The layout the bugbane update feed emits.
        Indicators indicators = load("bundle.json", NDJSON_BUNDLE);
        assertFalse(indicators.matchString("connecting to evil.example now", IndicatorType.DOMAIN).isEmpty());
        assertFalse(indicators.matchString("implant.apk", IndicatorType.FILE_NAME).isEmpty());
        assertTrue(indicators.matchString("innocuous.example", IndicatorType.DOMAIN).isEmpty());
    }

    @Test
    public void prettyPrintedBundleParsesIdentically() throws Exception {
        // Same indicators, arbitrary layout: the pull parser is layout-agnostic.
        Indicators indicators = load("pretty.stix2", PRETTY_BUNDLE);
        assertFalse(indicators.matchString("connecting to evil.example now", IndicatorType.DOMAIN).isEmpty());
    }

    @Test
    public void minifiedSingleLineBundleParsesIdentically() throws Exception {
        Indicators indicators = load("minified.json", NDJSON_BUNDLE.replace("\n", ""));
        assertFalse(indicators.matchString("connecting to evil.example now", IndicatorType.DOMAIN).isEmpty());
    }

    @Test
    public void mvtStyleFileStillLoads() throws Exception {
        String mvt = "{\"indicators\": [{\"domain-name:value\": [\"bad.example\"]}]}";
        Indicators indicators = load("mvt.json", mvt);
        assertFalse(indicators.matchString("dns query for bad.example", IndicatorType.DOMAIN).isEmpty());
    }

    @Test
    public void multiByteUtf8SurvivesChunkBoundaries() throws Exception {
        // Position a two-byte UTF-8 character ('é', 0xC3 0xA9) so it straddles the 4096-byte
        // boundary: the previous loader decoded fixed-size byte chunks independently, which
        // corrupted it (silently breaking that indicator); a character stream does not.
        String head = "{\n  \"objects\": [\n    {\"type\": \"indicator\", \"id\": \"indicator--";
        String tail = "\", \"pattern\": \"[domain-name:value = 'évil.example']\"}\n  ]\n}\n";
        int bytesBeforePattern = head.getBytes(StandardCharsets.UTF_8).length;
        int bytesFromIdEndToE = "\", \"pattern\": \"[domain-name:value = '".getBytes(StandardCharsets.UTF_8).length;
        // pad the id so the first byte of 'é' lands at offset 4095
        int pad = 4095 - bytesBeforePattern - bytesFromIdEndToE;
        StringBuilder id = new StringBuilder();
        for (int i = 0; i < pad; i++) id.append('x');
        String bundle = head + id + tail;
        assertEquals(4095, indexOfByte(bundle.getBytes(StandardCharsets.UTF_8), (byte) 0xC3));

        Indicators indicators = load("boundary.stix2", bundle);
        assertFalse(indicators.matchString("visit évil.example today", IndicatorType.DOMAIN).isEmpty());
    }

    static Stream<Arguments> hashKeyVariants() {
        return Stream.of(
                Arguments.of("file:hashes.'SHA-256'", FILE_HASH_SHA256),
                Arguments.of("file:hashes.SHA-256", FILE_HASH_SHA256),
                Arguments.of("file:hashes.SHA256", FILE_HASH_SHA256),
                Arguments.of("file:hashes.sha256", FILE_HASH_SHA256),
                Arguments.of("file:hashes.'SHA-1'", FILE_HASH_SHA1),
                Arguments.of("file:hashes.SHA-1", FILE_HASH_SHA1),
                Arguments.of("file:hashes.SHA1", FILE_HASH_SHA1),
                Arguments.of("file:hashes.sha1", FILE_HASH_SHA1),
                Arguments.of("file:hashes.'MD5'", FILE_HASH_MD5),
                Arguments.of("file:hashes.MD5", FILE_HASH_MD5),
                Arguments.of("file:hashes.md5", FILE_HASH_MD5),
                Arguments.of("app:cert.'SHA-256'", APP_CERT_HASH_SHA256),
                Arguments.of("app:cert.SHA-256", APP_CERT_HASH_SHA256),
                Arguments.of("app:cert.SHA256", APP_CERT_HASH_SHA256),
                Arguments.of("app:cert.sha256", APP_CERT_HASH_SHA256),
                Arguments.of("app:cert.'SHA-1'", APP_CERT_HASH_SHA1),
                Arguments.of("app:cert.SHA-1", APP_CERT_HASH_SHA1),
                Arguments.of("app:cert.sha1", APP_CERT_HASH_SHA1),
                Arguments.of("app:cert.'MD5'", APP_CERT_HASH_MD5),
                Arguments.of("app:cert.md5", APP_CERT_HASH_MD5),
                Arguments.of("domain-name:value", DOMAIN)
        );
    }

    @ParameterizedTest
    @MethodSource("hashKeyVariants")
    public void typeForKey_normalisesHashAlgorithms(String key, IndicatorType expected) {
        assertEquals(expected, Indicators.typeForKey(key));
    }

    @Test
    public void specQuotedSha256PatternIsLoaded() throws Exception {
        Indicators indicators = load("spec.stix2", stixPattern("file:hashes.'SHA-256'", SHA256));
        assertFalse(indicators.matchString(SHA256, FILE_HASH_SHA256).isEmpty());
    }

    @Test
    public void unquotedHyphenatedSha256PatternIsLoaded() throws Exception {
        Indicators indicators = load("hyphen.stix2", stixPattern("file:hashes.SHA-256", SHA256));
        assertFalse(indicators.matchString(SHA256, FILE_HASH_SHA256).isEmpty());
    }

    @Test
    public void compactSha256PatternIsLoaded() throws Exception {
        Indicators indicators = load("compact.stix2", stixPattern("file:hashes.SHA256", SHA256));
        assertFalse(indicators.matchString(SHA256, FILE_HASH_SHA256).isEmpty());
    }

    @Test
    public void lowercaseSha256PatternStillLoads() throws Exception {
        Indicators indicators = load("lower.stix2", stixPattern("file:hashes.sha256", SHA256));
        assertFalse(indicators.matchString(SHA256, FILE_HASH_SHA256).isEmpty());
    }

    @Test
    public void specQuotedSha1AndMd5PatternsAreLoaded() throws Exception {
        Indicators sha1 = load("sha1.stix2", stixPattern("file:hashes.'SHA-1'", SHA1));
        assertFalse(sha1.matchString(SHA1, FILE_HASH_SHA1).isEmpty());
        Indicators md5 = load("md5.stix2", stixPattern("file:hashes.'MD5'", MD5));
        assertFalse(md5.matchString(MD5, FILE_HASH_MD5).isEmpty());
    }

    @Test
    public void specQuotedAppCertSha256PatternIsLoaded() throws Exception {
        Indicators indicators = load("cert.stix2", stixPattern("app:cert.'SHA-256'", SHA256));
        assertFalse(indicators.matchString(SHA256, APP_CERT_HASH_SHA256).isEmpty());
    }

    @Test
    public void mvtStyleQuotedHashKeyIsLoaded() throws Exception {
        String mvt = "{\"indicators\": [{\"file:hashes.'SHA-256'\": [\"" + SHA256 + "\"]}]}";
        Indicators indicators = load("mvt-hash.json", mvt);
        assertFalse(indicators.matchString(SHA256, FILE_HASH_SHA256).isEmpty());
    }

    @Test
    public void stixRelationshipAttributesMalwareFamily() throws Exception {
        Indicators indicators = load("predator.stix2", STIX_WITH_RELATIONSHIP);
        List<Detection> detections = indicators.matchString("shortenurls.me", DOMAIN);
        assertEquals(1, detections.size());
        assertEquals(List.of("Predator", "DOMAIN", "shortenurls.me"), detections.get(0).getValue());
    }

    @Test
    public void mvtStyleMatchHasEmptyMalwareFamily() throws Exception {
        String mvt = "{\"indicators\": [{\"domain-name:value\": [\"bad.example\"]}]}";
        Indicators indicators = load("mvt.json", mvt);
        List<Detection> detections = indicators.matchString("dns query for bad.example", DOMAIN);
        assertEquals(1, detections.size());
        assertEquals(List.of("", "DOMAIN", "dns query for bad.example"), detections.get(0).getValue());
    }

    @Test
    public void stixFileLevelMalwareFallback() throws Exception {
        Indicators indicators = load("family.stix2", STIX_WITHOUT_RELATIONSHIP);
        List<Detection> detections = indicators.matchString("implant.apk", FILE_NAME);
        assertEquals(1, detections.size());
        assertEquals(List.of("Pegasus", "FILE_NAME", "implant.apk"), detections.get(0).getValue());
    }

    @Test
    public void processIocDoesNotMatchInsideUnderscoreToken() throws Exception {
        Indicators indicators = load("proc.stix2", stixPattern("process:name", "bh"));
        assertTrue(indicators.matchString("rcu_bh", PROCESS).isEmpty());
    }

    @Test
    public void processIocMatchesExactName() throws Exception {
        Indicators indicators = load("proc.stix2", stixPattern("process:name", "bh"));
        List<Detection> detections = indicators.matchString("bh", PROCESS);
        assertEquals(1, detections.size());
        assertEquals(List.of("", "PROCESS", "bh"), detections.get(0).getValue());
    }

    @Test
    public void processIocMatchesHyphenatedName() throws Exception {
        Indicators indicators = load("proc.stix2", stixPattern("process:name", "lru-add-drain"));
        assertFalse(indicators.matchString("lru-add-drain", PROCESS).isEmpty());
    }

    @Test
    public void processIocMatchesTruncatedCommName() throws Exception {
        Indicators indicators = load("proc.stix2", stixPattern("process:name", "com.bad.actor.malware"));
        assertFalse(indicators.matchString("com.bad.actor.ma", PROCESS).isEmpty());
        assertFalse(indicators.matchString("com.bad.actor.m", PROCESS).isEmpty());
    }

    @Test
    public void domainIocStillMatchesInsideSentence() throws Exception {
        Indicators indicators = load("dom.stix2", stixPattern("domain-name:value", "evil.example"));
        assertFalse(indicators.matchString("connecting to evil.example now", DOMAIN).isEmpty());
    }

    @Test
    public void domainIocMatchesSubdomains() throws Exception {
        Indicators indicators = load("dom.stix2", stixPattern("domain-name:value", "evil.example"));
        assertFalse(indicators.matchString("more.evil.example", DOMAIN).isEmpty());
        assertFalse(indicators.matchString("a.b.evil.example", DOMAIN).isEmpty());
        assertFalse(indicators.matchString("resolved more.evil.example now", DOMAIN).isEmpty());
        assertTrue(indicators.matchString("notevil.example", DOMAIN).isEmpty());
        assertFalse(indicators.matchString("evil.example.", DOMAIN).isEmpty());
        assertFalse(indicators.matchString("https://evil.example:443/x", DOMAIN).isEmpty());
        assertTrue(indicators.matchString("more-evil.example", DOMAIN).isEmpty());
        assertTrue(indicators.matchString("evil.example.org", DOMAIN).isEmpty());
        assertTrue(indicators.matchString("evil.example-cdn.org", DOMAIN).isEmpty());
    }

    @Test
    public void wwwDomainIocMatchesBareAndWwwHost() throws Exception {
        // Same gap as mvt-project/mvt#1010: feeds ship www.evil.com; hosts may be bare.
        Indicators indicators = load("www.stix2", stixPattern("domain-name:value", "www.evil.com"));
        assertFalse(indicators.matchString("https://www.evil.com/path", DOMAIN).isEmpty());
        assertFalse(indicators.matchString("http://WWW.EVIL.COM/", DOMAIN).isEmpty());
        assertFalse(indicators.matchString("https://evil.com/path", DOMAIN).isEmpty());
        assertFalse(indicators.matchString("https://EVIL.COM/", DOMAIN).isEmpty());
        assertFalse(indicators.matchString("https://www.evil.com:8443/x", DOMAIN).isEmpty());
        assertFalse(indicators.matchString("https://user:pw@www.evil.com/", DOMAIN).isEmpty());
        assertFalse(indicators.matchString("https://evil.com:8443/x", DOMAIN).isEmpty());
        assertFalse(indicators.matchString("visit evil.com now", DOMAIN).isEmpty());
        assertTrue(indicators.matchString("https://other.evil.com/path", DOMAIN).isEmpty());
        assertTrue(indicators.matchString("https://sub.evil.com/path", DOMAIN).isEmpty());
        assertTrue(indicators.matchString("https://www.notevil.com/path", DOMAIN).isEmpty());
        assertTrue(indicators.matchString("https://www.evil.com.attacker.net/path", DOMAIN).isEmpty());
    }

    @Test
    public void ipIocDoesNotMatchLongerAddress() throws Exception {
        Indicators indicators = load("ip.stix2", stixPattern("ipv4-addr:value", "1.2.3.4"));
        assertFalse(indicators.matchString("connect 1.2.3.4:443", DOMAIN).isEmpty());
        assertTrue(indicators.matchString("11.2.3.4", DOMAIN).isEmpty());
        assertTrue(indicators.matchString("1.2.3.45", DOMAIN).isEmpty());
        assertTrue(indicators.matchString("1.2.3.4.5", DOMAIN).isEmpty());
    }

    @Test
    public void urlPatternWithQueryStringIsPreserved() throws Exception {
        String url = "https://example.com/track?id=1";
        String stix = "{\"objects\":[{\"type\":\"indicator\",\"pattern\":\"[url:value='" + url + "']\"}]}";
        Indicators indicators = load("url.stix2", stix);

        List<Detection> detections = indicators.matchString(url, URL);
        assertEquals(1, detections.size());
        assertEquals(List.of("", "URL", url), detections.get(0).getValue());

        assertTrue(indicators.matchString("https://example.com/track?id", URL).isEmpty());
        assertTrue(indicators.matchString("https://example.com/track?id=2", URL).isEmpty());
    }

    @Test
    public void filePathPatternWithEscapedQuoteIsPreserved() throws Exception {
        String path = "C:\\Users\\O'Brien";
        String pattern = "[file:path='C:\\\\Users\\\\O\\'Brien']";
        String stix = "{\"objects\":[{\"type\":\"indicator\",\"pattern\":\""
                + pattern.replace("\\", "\\\\")
                + "\"}]}";
        Indicators indicators = load("path.stix2", stix);

        List<Detection> detections = indicators.matchString(path, FILE_PATH);
        assertEquals(1, detections.size());
        assertEquals(List.of("", "FILE_PATH", path), detections.get(0).getValue());

        assertTrue(indicators.matchString("C:\\Users\\O", FILE_PATH).isEmpty());
        assertTrue(indicators.matchString("C:\\Users\\OBrien", FILE_PATH).isEmpty());
    }

    @Test
    public void appIdIocDoesNotMatchLongerPackage() throws Exception {
        Indicators indicators = load("app.stix2", stixPattern("app:id", "com.foo"));
        assertTrue(indicators.matchString("com.foo.bar", APP_ID).isEmpty());
        assertFalse(indicators.matchString("com.foo", APP_ID).isEmpty());
    }

    @Test
    public void directoryIndicatorMatchesFilesInside() throws Exception {
        Indicators indicators = load("dir.stix2", stixPattern("file:path", "/data/local/tmp/wd/"));
        // The directory itself (files.json lists it without a trailing slash) and anything under it.
        for (String p : new String[]{
                "/data/local/tmp/wd/",
                "/data/local/tmp/wd",
                "/data/local/tmp/wd/fs.db",
                "/data/local/tmp/wd/payload.dex",
                "/data/local/tmp/wd/Payload.dex",
                "/data/local/tmp/wd/1.dex",
                "/data/local/tmp/wd/.hidden",
                "/data/local/tmp/wd/_cache",
                "/data/local/tmp/wd/sub/x",
        }) {
            assertEquals(1, indicators.matchString(p, FILE_PATH).size(), p);
        }
        // A sibling directory or file whose name starts with the same letters is a different path.
        for (String p : new String[]{
                "/data/local/tmp/wdx/fs.db",
                "/data/local/tmp/wd.bak",
                "/data/local/tmp/wd2",
        }) {
            assertTrue(indicators.matchString(p, FILE_PATH).isEmpty(), p);
        }
    }

    @Test
    public void filePathIndicatorMatchesWholeComponentOnly() throws Exception {
        Indicators indicators = load("file.stix2", stixPattern("file:path", "/private/var/tmp/hooker"));
        assertFalse(indicators.matchString("/private/var/tmp/hooker", FILE_PATH).isEmpty());
        assertFalse(indicators.matchString("sh /private/var/tmp/hooker --daemon", FILE_PATH).isEmpty());
        assertFalse(indicators.matchString("/private/var/tmp/hooker/x", FILE_PATH).isEmpty());
        assertTrue(indicators.matchString("/private/var/tmp/hookers", FILE_PATH).isEmpty());
        assertTrue(indicators.matchString("/private/var/tmp/hooker2", FILE_PATH).isEmpty());
        assertTrue(indicators.matchString("/private/var/tmp/hooker.plist", FILE_PATH).isEmpty());
        assertTrue(indicators.matchString("x/private/var/tmp/hooker", FILE_PATH).isEmpty());
    }

    @Test
    public void bundledFilePathIndicatorsMatchThemselvesAndDirectoriesTheirFiles() throws Exception {
        Indicators indicators = new Indicators();
        indicators.loadFromDirectory(Paths.get("src", "test", "resources", "iocs").toFile());
        Path fixture = Paths.get("src", "test", "resources", "iocs", "bundled_file_paths.json");
        String json = new String(Files.readAllBytes(fixture), StandardCharsets.UTF_8);
        List<String> paths = mvtFilePaths(json);
        assertEquals(49, paths.size());
        for (String path : paths) {
            assertFalse(indicators.matchString(path, FILE_PATH).isEmpty(), path);
            // Every bundled path folds the same either way, so the folding change is a no-op for it.
            assertEquals(path.toLowerCase(java.util.Locale.ROOT), Indicators.foldPerChar(path), path);
            if (path.endsWith("/")) {
                assertFalse(indicators.matchString(path + "file.txt", FILE_PATH).isEmpty(), path);
            }
        }
    }

    @Test
    public void dottedCapitalIIndicatorMatchesItselfAndPlainI() throws Exception {
        String name = "\u0130stanbul.apk";
        Indicators indicators = load("tr.stix2", stixPattern("file:name", name));
        assertEquals(1, indicators.matchString(name, FILE_NAME).size());
        assertEquals(1, indicators.matchString("istanbul.apk", FILE_NAME).size());
        assertEquals(1, indicators.matchString("\u0130STANBUL.APK", FILE_NAME).size());
    }

    @Test
    public void dottedCapitalIFilePathIndicatorMatchesItselfAndPlainI() throws Exception {
        Indicators indicators = load("trp.stix2", stixPattern("file:path", "/sdcard/\u0130ndir/payload.apk"));
        assertEquals(1, indicators.matchString("/sdcard/\u0130ndir/payload.apk", FILE_PATH).size());
        assertEquals(1, indicators.matchString("/sdcard/indir/payload.apk", FILE_PATH).size());
    }

    @Test
    public void dottedCapitalIDomainIndicatorMatchesItselfAndPlainI() throws Exception {
        Indicators indicators = load("trd.stix2", stixPattern("domain-name:value", "\u0130stanbul.example"));
        assertEquals(1, indicators.matchString("\u0130stanbul.example", DOMAIN).size());
        assertEquals(1, indicators.matchString("istanbul.example", DOMAIN).size());
    }

    @Test
    public void finalSigmaIndicatorMatchesItselfAndPlainSigma() throws Exception {
        Indicators indicators = load("gr.stix2", stixPattern("file:name", "\u039f\u0394\u039f\u03a3"));
        assertEquals(1, indicators.matchString("\u039f\u0394\u039f\u03a3", FILE_NAME).size());
        assertEquals(1, indicators.matchString("\u03bf\u03b4\u03bf\u03c3", FILE_NAME).size());
    }

    /** The `file:path` values of an MVT-style indicator file (one list of strings). */
    private static List<String> mvtFilePaths(String json) {
        org.json.JSONArray array = new org.json.JSONObject(json)
                .getJSONArray("indicators")
                .getJSONObject(0)
                .getJSONArray("file:path");
        List<String> paths = new java.util.ArrayList<>();
        for (int i = 0; i < array.length(); i++) paths.add(array.getString(i));
        return paths;
    }

    private static final String STIX_WITH_RELATIONSHIP =
            "{\"type\":\"bundle\",\"objects\":["
            + "{\"type\":\"malware\",\"id\":\"malware--1\",\"name\":\"Predator\"},"
            + "{\"type\":\"indicator\",\"id\":\"indicator--1\",\"pattern\":\"[domain-name:value='shortenurls.me']\"},"
            + "{\"type\":\"relationship\",\"relationship_type\":\"indicates\","
            + "\"source_ref\":\"indicator--1\",\"target_ref\":\"malware--1\"}"
            + "]}";

    private static final String STIX_WITHOUT_RELATIONSHIP =
            "{\"type\":\"bundle\",\"objects\":["
            + "{\"type\":\"malware\",\"id\":\"malware--1\",\"name\":\"Pegasus\"},"
            + "{\"type\":\"indicator\",\"id\":\"indicator--1\",\"pattern\":\"[file:name = 'implant.apk']\"}"
            + "]}";

    private static String stixPattern(String key, String value) {
        return "{\"objects\":[{\"type\":\"indicator\",\"pattern\":\"[" + key + " = '" + value + "']\"}]}";
    }

    private static int indexOfByte(byte[] bytes, byte value) {
        for (int i = 0; i < bytes.length; i++) {
            if (bytes[i] == value) return i;
        }
        return -1;
    }
}

package org.osservatorionessuno.libmvt.android.artifacts;

import org.junit.jupiter.api.Test;
import org.osservatorionessuno.libmvt.ResourcesUtils;
import org.osservatorionessuno.libmvt.common.AlertLevel;
import org.osservatorionessuno.libmvt.common.Detection;
import org.osservatorionessuno.libmvt.common.DetectionType;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.osservatorionessuno.libmvt.ResourcesUtils.readResourceBytes;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.assertDetection;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.assertDetectionCount;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.assertDetectionValue;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.assertDetectionValueContains;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.indicatorsFromJson;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.streamArtifact;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.streamRecords;

public class TombstoneCrashesTest {

    @Test
    public void testPaths() {
        assertEquals(List.of("**/tombstone*"), new TombstoneCrashes().paths());
    }

    @Test
    public void testParsing() throws Exception {
        List<Object> parsed = streamRecords(
                TombstoneCrashes::new,
                "dummy",
                ResourcesUtils.readResource("android_data/tombstone_process.txt"));

        assertEquals(1, parsed.size());

        @SuppressWarnings("unchecked")
        Map<String, Object> rec = (Map<String, Object>) parsed.get(0);
        assertEquals("mtk.ape.decoder", rec.get("process_name"));
        assertEquals(25541, rec.get("pid"));
        assertEquals(21307, rec.get("tid"));
        assertEquals(1046, rec.get("uid"));
        assertEquals(
                "/vendor/bin/hw/android.hardware.media.c2@1.2-mediatek",
                rec.get("binary_path"));
        assertEquals(
                "/vendor/bin/hw/android.hardware.media.c2@1.2-mediatek",
                ((List<?>) rec.get("command_line")).get(0));
        assertEquals("2023-04-12 12:32:40.518290", rec.get("timestamp"));
        assertEquals(
                "android.hardware.media.c2@1.2-mediatek",
                TombstoneCrashes.crashLabel(rec));
        @SuppressWarnings("unchecked")
        var referenced = (java.util.Set<String>) rec.get("referenced_files");
        assertNotNull(referenced);
        assertTrue(referenced.contains(
                "/apex/com.android.runtime/lib/bionic/libc.so"));
        assertTrue(referenced.contains(
                "/vendor/lib/libcodec2_soft_mtk_apedec.so"));
    }

    @Test
    public void testParseProtobuf() throws Exception {
        byte[] data = readResourceBytes("android_data/tombstone_process.pb");
        List<Object> parsed = streamRecords(
                TombstoneCrashes::new,
                "FS/data/tombstones/tombstone_process.pb",
                new ByteArrayInputStream(data));

        assertEquals(1, parsed.size());

        @SuppressWarnings("unchecked")
        Map<String, Object> rec = (Map<String, Object>) parsed.get(0);
        assertEquals("mtk.ape.decoder", rec.get("process_name"));
        assertEquals(25541, rec.get("pid"));
        assertEquals(1046, rec.get("uid"));
        assertEquals(
                "/vendor/bin/hw/android.hardware.media.c2@1.2-mediatek",
                ((List<?>) rec.get("command_line")).get(0));
        assertEquals(
                "/vendor/bin/hw/android.hardware.media.c2@1.2-mediatek",
                rec.get("binary_path"));
        assertEquals("2023-04-12 12:32:40.518290", rec.get("timestamp"));
        @SuppressWarnings("unchecked")
        var referenced = (java.util.Set<String>) rec.get("referenced_files");
        assertNotNull(referenced);
        assertTrue(referenced.contains(
                "/apex/com.android.runtime/lib/bionic/libc.so"));
        assertFalse(referenced.isEmpty());
    }

    @Test
    public void testParsePidLineWithPpidKeepsCrashThreadName() throws Exception {
        // Newer Android dumps insert ppid between pid and tid. Positional parsers miss `name:`.
        String dump = String.join("\n",
                "Timestamp: 2026-07-16 13:10:28.933796599+0200",
                "Cmdline: /vendor/bin/hw/android.hardware.biometrics.fingerprint-service.goodix",
                "pid: 1348, ppid: 1, tid: 1910, name: android.hardwar  >>> /vendor/bin/hw/android.hardware.biometrics.fingerprint-service.goodix <<<",
                "uid: 1000",
                // Later per-thread dump must not replace the crashing thread / binary identity.
                "pid: 1348, ppid: 1, tid: 6004, name: SensorPollingWo  >>> /vendor/bin/hw/android.hardware.biometrics.fingerprint-service.goodix <<<",
                "uid: 1000");

        @SuppressWarnings("unchecked")
        Map<String, Object> rec = parseText(dump);

        assertEquals("android.hardwar", rec.get("process_name"));
        assertEquals(1348, rec.get("pid"));
        assertEquals(1910, rec.get("tid"));
        assertEquals(1000, rec.get("uid"));
        assertEquals(
                "/vendor/bin/hw/android.hardware.biometrics.fingerprint-service.goodix",
                rec.get("binary_path"));
        assertEquals(
                "android.hardware.biometrics.fingerprint-service.goodix",
                TombstoneCrashes.crashLabel(rec));
    }

    @Test
    public void testParseLegacyPidLineWithoutPpid() throws Exception {
        String dump = String.join("\n",
                "Timestamp: 2023-04-12 12:32:40.518290+0200",
                "Cmd line: /vendor/bin/hw/android.hardware.media.c2@1.2-mediatek",
                "pid: 25541, tid: 21307, name: mtk.ape.decoder  >>> /vendor/bin/hw/android.hardware.media.c2@1.2-mediatek <<<",
                "uid: 1046");

        @SuppressWarnings("unchecked")
        Map<String, Object> rec = parseText(dump);

        assertEquals("mtk.ape.decoder", rec.get("process_name"));
        assertEquals(25541, rec.get("pid"));
        assertEquals(21307, rec.get("tid"));
        assertEquals(
                "/vendor/bin/hw/android.hardware.media.c2@1.2-mediatek",
                rec.get("binary_path"));
        assertEquals(
                "/vendor/bin/hw/android.hardware.media.c2@1.2-mediatek",
                ((List<?>) rec.get("command_line")).get(0));
    }

    @Test
    public void testParsePackageProcessSetsPackageNameFromBinaryPath() throws Exception {
        String dump = String.join("\n",
                "Timestamp: 2026-01-01 00:00:00.000000+0000",
                "Cmdline: com.example.app",
                "pid: 42, tid: 42, name: example.app  >>> com.example.app <<<",
                "uid: 10123");

        @SuppressWarnings("unchecked")
        Map<String, Object> rec = parseText(dump);

        assertEquals("com.example.app", rec.get("package_name"));
        assertEquals("com.example.app", rec.get("binary_path"));
        assertEquals("com.example.app", TombstoneCrashes.crashLabel(rec));
    }

    @Test
    public void testParsePidLineRequiresBinaryPathWhenArrowPresent() {
        Map<String, Object> rec = new HashMap<>();
        assertThrows(
                IllegalArgumentException.class,
                () -> TombstoneCrashes.parsePidLine("pid: 1, tid: 1, name: x  >>>  <<<", rec));
    }

    @Test
    public void testCrashLabelPrefersBinaryThenCmdlineThenPackage() {
        Map<String, Object> all = new HashMap<>();
        all.put("binary_path", "/system/bin/surfaceflinger");
        all.put("command_line", List.of("/ignored/cmdline"));
        all.put("package_name", "com.ignored");
        assertEquals("surfaceflinger", TombstoneCrashes.crashLabel(all));

        Map<String, Object> cmdlineOnly = new HashMap<>();
        cmdlineOnly.put("command_line", List.of("/vendor/bin/hw/android.hardware.foo"));
        assertEquals("android.hardware.foo", TombstoneCrashes.crashLabel(cmdlineOnly));

        Map<String, Object> packageOnly = new HashMap<>();
        packageOnly.put("package_name", "com.example.app");
        assertEquals("com.example.app", TombstoneCrashes.crashLabel(packageOnly));

        assertEquals("", TombstoneCrashes.crashLabel(Map.of()));
    }

    @Test
    public void testCheckIndicatorsUidUsesBinaryBasenameAndTimestamp() throws Exception {
        String dump = String.join("\n",
                "Timestamp: 2026-07-16 13:10:28.933796+0200",
                "Cmdline: /vendor/bin/hw/android.hardware.biometrics.fingerprint-service.goodix",
                "pid: 1348, ppid: 1, tid: 1910, name: android.hardwar  >>> /vendor/bin/hw/android.hardware.biometrics.fingerprint-service.goodix <<<",
                "uid: 1000");

        TombstoneCrashes tc = parseWithEmptyIndicators(dump);

        assertDetection(tc.detected, DetectionType.TOMBSTONE_CRASHES_UID, AlertLevel.MEDIUM);
        assertDetectionValue(
                tc.detected,
                DetectionType.TOMBSTONE_CRASHES_UID,
                List.of(
                        "android.hardware.biometrics.fingerprint-service.goodix",
                        "1000",
                        "2026-07-16 13:10:28.933796"));
    }

    @Test
    public void testCheckIndicatorsFlagsRootAndShellUids() throws Exception {
        for (int uid : new int[] {0, 2000}) {
            String dump = String.join("\n",
                    "Timestamp: 2026-01-01 00:00:00.000000+0000",
                    "Cmdline: /system/bin/surfaceflinger",
                    "pid: 1, tid: 1, name: surfaceflinger  >>> /system/bin/surfaceflinger <<<",
                    "uid: " + uid);

            TombstoneCrashes tc = parseWithEmptyIndicators(dump);
            assertDetectionCount(tc.detected, DetectionType.TOMBSTONE_CRASHES_UID, 1);
            assertDetectionValueContains(
                    tc.detected, DetectionType.TOMBSTONE_CRASHES_UID, Integer.toString(uid));
            assertDetectionValueContains(
                    tc.detected, DetectionType.TOMBSTONE_CRASHES_UID, "surfaceflinger");
        }
    }

    @Test
    public void testCheckIndicatorsFlagsSystemAndShellUidsOfSecondaryProfile() throws Exception {
        for (int uid : new int[] {101000, 1001000, 102000, 1002000}) {
            String dump = String.join("\n",
                    "Timestamp: 2026-01-01 00:00:00.000000+0000",
                    "Cmdline: /system/bin/surfaceflinger",
                    "pid: 1, tid: 1, name: surfaceflinger  >>> /system/bin/surfaceflinger <<<",
                    "uid: " + uid);

            TombstoneCrashes tc = parseWithEmptyIndicators(dump);
            assertDetectionCount(tc.detected, DetectionType.TOMBSTONE_CRASHES_UID, 1);
            assertDetectionValueContains(
                    tc.detected, DetectionType.TOMBSTONE_CRASHES_UID, Integer.toString(uid));
        }
    }

    @Test
    public void testCheckIndicatorsIgnoresAppUidsOfSecondaryProfile() throws Exception {
        // An app of user 10, and app ids that merely end in 000 (12000, user 10 + 12000).
        for (int uid : new int[] {1010123, 12000, 1012000}) {
            String dump = String.join("\n",
                    "Timestamp: 2026-01-01 00:00:00.000000+0000",
                    "Cmdline: /system/bin/surfaceflinger",
                    "pid: 1, tid: 1, name: surfaceflinger  >>> /system/bin/surfaceflinger <<<",
                    "uid: " + uid);

            TombstoneCrashes tc = parseWithEmptyIndicators(dump);
            assertDetectionCount(tc.detected, DetectionType.TOMBSTONE_CRASHES_UID, 0);
        }
    }

    @Test
    public void testCheckIndicatorsIgnoresNonSuspiciousUid() throws Exception {
        // Fixture uid 1046 (mediacodec) must not raise TOMBSTONE_CRASHES_UID.
        TombstoneCrashes tc;
        try (InputStream data = ResourcesUtils.readResource("android_data/tombstone_process.txt")) {
            tc = streamArtifact(
                    TombstoneCrashes::new,
                    "tombstone_process",
                    data,
                    indicatorsFromJson("{ \"indicators\": [] }"));
        }

        assertDetectionCount(tc.detected, DetectionType.TOMBSTONE_CRASHES_UID, 0);
    }

    @Test
    public void testCheckIndicatorsWithoutIndicatorsDoesNothing() throws Exception {
        String dump = String.join("\n",
                "Timestamp: 2026-01-01 00:00:00.000000+0000",
                "pid: 1, tid: 1, name: init  >>> /system/bin/init <<<",
                "uid: 0");
        TombstoneCrashes tc = streamArtifact(TombstoneCrashes::new, "tombstone", stream(dump));
        assertTrue(tc.detected.isEmpty());
    }

    @Test
    public void testCheckIndicatorsKeepsDistinctTimestamps() throws Exception {
        // Same binary/uid at two times must not collapse when detections are grouped by value.
        // Two crashes are two tombstone files, so they reach the report as two artifacts.
        String binary = "/vendor/bin/hw/android.hardware.biometrics.fingerprint-service.goodix";
        List<Detection> all = new ArrayList<>();
        for (String timestamp : List.of("2026-07-16 13:10:28.933796", "2026-03-16 17:15:00.099791")) {
            String dump = String.join("\n",
                    "Timestamp: " + timestamp + "+0000",
                    "Cmdline: " + binary,
                    "pid: 1348, ppid: 1, tid: 1910, name: android.hardwar  >>> " + binary + " <<<",
                    "uid: 1000");
            all.addAll(parseWithEmptyIndicators(dump).detected);
        }

        assertDetectionCount(all, DetectionType.TOMBSTONE_CRASHES_UID, 2);
        assertEquals(
                2,
                org.osservatorionessuno.libmvt.common.GroupedDetection.group(all, null)
                        .stream()
                        .filter(g -> DetectionType.TOMBSTONE_CRASHES_UID.getId().equals(g.getId()))
                        .findFirst()
                        .orElseThrow()
                        .getDetections()
                        .size());
    }

    @Test
    public void testCheckIndicators() throws Exception {
        TombstoneCrashes tc;
        try (InputStream data = ResourcesUtils.readResource("android_data/tombstone_process.txt")) {
            tc = streamArtifact(
                    TombstoneCrashes::new,
                    "tombstone_process",
                    data,
                    indicatorsFromJson(
                            "{ \"indicators\": [ { \"process:name\": [ \"mtk.ape.decoder\" ] } ] }"));
        }

        assertFalse(tc.detected.isEmpty());
        assertDetection(tc.detected, DetectionType.IOC_MATCH, AlertLevel.CRITICAL);
        assertDetectionValueContains(tc.detected, DetectionType.IOC_MATCH, "mtk.ape.decoder");
    }

    @Test
    public void testCheckIndicatorsMatchesCmdlineProcessBasename() throws Exception {
        String dump = String.join("\n",
                "Timestamp: 2026-01-01 00:00:00.000000+0000",
                "Cmdline: /vendor/bin/hw/evil.hardware.service",
                "pid: 9, tid: 9, name: evil.hardware.  >>> /vendor/bin/hw/evil.hardware.service <<<",
                "uid: 1046");

        TombstoneCrashes tc = streamArtifact(
                TombstoneCrashes::new,
                "tombstone",
                stream(dump),
                indicatorsFromJson(
                        "{ \"indicators\": [ { \"process:name\": [ \"evil.hardware.service\" ] } ] }"));

        assertDetection(tc.detected, DetectionType.IOC_MATCH, AlertLevel.CRITICAL);
        assertDetectionValueContains(
                tc.detected, DetectionType.IOC_MATCH, "evil.hardware.service");
    }

    @Test
    public void testParseTextCollectsOpenFilesAndEveryBacktrace() throws Exception {
        String dump = String.join("\n",
                "Timestamp: 2026-07-16 13:10:28.933796+0200",
                "Cmdline: /vendor/bin/hw/android.hardware.biometrics.fingerprint-service.goodix",
                "pid: 1348, ppid: 1, tid: 1910, name: android.hardwar  >>> /vendor/bin/hw/android.hardware.biometrics.fingerprint-service.goodix <<<",
                "uid: 1000",
                "backtrace:",
                "      #00 pc 0000000000013380  /vendor/lib64/libutils.so (editArrayImpl+48)",
                "      #01 pc 000000000006d498  /vendor/lib64/libgf_hal.so (hasUpEvt+24)",
                "",
                "memory near x0:",
                "pid: 1348, ppid: 1, tid: 6004, name: SensorPollingWo  >>> /vendor/bin/hw/android.hardware.biometrics.fingerprint-service.goodix <<<",
                "backtrace:",
                "      #00 pc 000000000003fe04  /vendor/lib64/fp_utils.so (SensorPollingWorkerThread+36)",
                "open files:",
                "    fd 0: /dev/null (unowned)",
                "    fd 5: /dev/goodix_fp (unowned)",
                "    fd 3: socket:[27156] (unowned)");

        @SuppressWarnings("unchecked")
        Map<String, Object> rec = parseText(dump);
        @SuppressWarnings("unchecked")
        var referenced = (java.util.Set<String>) rec.get("referenced_files");
        assertNotNull(referenced);
        assertTrue(referenced.contains("/vendor/lib64/libutils.so"));
        assertTrue(referenced.contains("/vendor/lib64/libgf_hal.so"));
        // Second backtrace section must also be collected.
        assertTrue(referenced.contains("/vendor/lib64/fp_utils.so"));
        assertTrue(referenced.contains("/dev/null"));
        assertTrue(referenced.contains("/dev/goodix_fp"));
        assertTrue(referenced.contains("socket:[27156]"));
        // First crash header still wins for process identity.
        assertEquals("android.hardwar", rec.get("process_name"));
    }

    @Test
    public void testCheckIndicatorsMatchesReferencedFilePathIoc() throws Exception {
        String dump = String.join("\n",
                "Timestamp: 2026-07-16 13:10:28.933796+0200",
                "Cmdline: /system/bin/toybox",
                "pid: 1, tid: 1, name: toybox  >>> /system/bin/toybox <<<",
                "uid: 1046",
                "backtrace:",
                "      #00 pc 00001000  /data/local/tmp/evil.so (evil+0)",
                "open files:",
                "    fd 3: /data/local/tmp/payload (unowned)");

        TombstoneCrashes tc = streamArtifact(
                TombstoneCrashes::new,
                "tombstone",
                stream(dump),
                indicatorsFromJson(
                        "{ \"indicators\": [ { \"file:path\": [ \"/data/local/tmp/evil.so\","
                                + " \"/data/local/tmp/payload\" ] } ] }"));

        assertDetection(tc.detected, DetectionType.IOC_MATCH, AlertLevel.CRITICAL);
        assertDetectionValueContains(tc.detected, DetectionType.IOC_MATCH, "/data/local/tmp/evil.so");
        assertDetectionValueContains(tc.detected, DetectionType.IOC_MATCH, "/data/local/tmp/payload");
    }

    private static Map<String, Object> parseText(String dump) throws Exception {
        List<Object> parsed = streamRecords(TombstoneCrashes::new, "tombstone", stream(dump));
        assertEquals(1, parsed.size());
        @SuppressWarnings("unchecked")
        Map<String, Object> rec = (Map<String, Object>) parsed.get(0);
        return rec;
    }

    private static TombstoneCrashes parseWithEmptyIndicators(String dump) throws Exception {
        return streamArtifact(
                TombstoneCrashes::new,
                "tombstone",
                stream(dump),
                indicatorsFromJson("{ \"indicators\": [] }"));
    }

    private static InputStream stream(String dump) {
        return new ByteArrayInputStream(dump.getBytes(StandardCharsets.UTF_8));
    }
}

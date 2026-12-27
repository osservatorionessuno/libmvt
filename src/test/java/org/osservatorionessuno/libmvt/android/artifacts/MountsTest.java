package org.osservatorionessuno.libmvt.android.artifacts;

import org.junit.jupiter.api.Test;
import org.osservatorionessuno.libmvt.ResourcesUtils;
import org.osservatorionessuno.libmvt.common.AlertLevel;
import org.osservatorionessuno.libmvt.common.DetectionType;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.assertDetection;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.assertDetectionCount;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.assertDetectionValueContains;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.assertDetectionValueDoesNotContain;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.streamArtifact;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.streamRecords;

public class MountsTest {

    @Test
    public void testParsingJson() throws Exception {
        List<Object> parsed = streamRecords(
                Mounts::new,
                "mounts.json",
                ResourcesUtils.readResource("androidqf/mounts.json"));
        assertEquals(3, parsed.size());

        @SuppressWarnings("unchecked")
        Map<String, Object> system = (Map<String, Object>) parsed.get(0);
        assertEquals("/system", system.get("mount_point"));
        assertEquals("ext4", system.get("filesystem_type"));
        assertFalse((Boolean) system.get("is_read_write"));

        @SuppressWarnings("unchecked")
        Map<String, Object> dataMount = (Map<String, Object>) parsed.get(1);
        assertEquals("/data", dataMount.get("mount_point"));
        assertTrue((Boolean) dataMount.get("is_read_write"));
    }

    @Test
    public void testParsingJsonl() throws Exception {
        List<Object> parsed = streamRecords(
                Mounts::new,
                "mounts.jsonl",
                ResourcesUtils.readResource("androidqf/mounts.jsonl"));
        assertEquals(3, parsed.size());

        @SuppressWarnings("unchecked")
        Map<String, Object> product = (Map<String, Object>) parsed.get(2);
        assertEquals("/product", product.get("mount_point"));
        assertEquals("ext4", product.get("filesystem_type"));
        assertTrue((Boolean) product.get("is_read_write"));
    }

    /** A corrupt JSON-lines entry is skipped; the entries after it are still parsed. */
    @Test
    public void testCorruptJsonlLineIsSkipped() throws Exception {
        String data = "\"/dev/block/dm-0 on /system type ext4 (ro,relatime)\"\n"
                + "123\n"
                + "\"/dev/block/dm-1 on /data type f2fs (rw,relatime)\"\n";
        Mounts mounts = streamArtifact(
                Mounts::new,
                "mounts.jsonl",
                new ByteArrayInputStream(data.getBytes(StandardCharsets.UTF_8)));

        assertEquals(2, mounts.getRecordCount());
        assertEquals(1, mounts.getSkippedRecords());
    }

    @Test
    public void testCheckIndicators() throws Exception {
        Mounts mounts = streamArtifact(
                Mounts::new,
                "mounts.json",
                ResourcesUtils.readResource("androidqf/mounts.json"));

        assertDetection(mounts.detected, DetectionType.MOUNTS_SYSTEM, AlertLevel.HIGH);
        assertDetectionValueContains(mounts.detected, DetectionType.MOUNTS_SYSTEM, "/product");
        assertDetection(mounts.detected, DetectionType.MOUNTS_SUSPICIOUS, AlertLevel.LOW);
        assertDetectionValueContains(mounts.detected, DetectionType.MOUNTS_SUSPICIOUS, "rw");
        assertDetection(mounts.detected, DetectionType.MOUNTS_DATA, AlertLevel.LOG);
        assertDetectionValueContains(mounts.detected, DetectionType.MOUNTS_DATA, "/data");
    }

    @Test
    public void testNoatimeBelowAllowlistedPartitionIsNotSuspicious() throws Exception {
        String lines = "\"/dev/block/dm-3 on /product/app type ext4 (ro,seclabel,noatime)\"\n"
                + "\"/dev/block/dm-4 on /system_ext/priv-app type ext4 (ro,seclabel,nodiratime,noatime)\"\n"
                + "\"/dev/block/dm-5 on /productx type ext4 (ro,seclabel,noatime)\"\n"
                + "\"/dev/block/dm-6 on /system type ext4 (ro,seclabel,noatime)\"\n";
        Mounts mounts = streamArtifact(
                Mounts::new,
                "mounts.jsonl",
                new ByteArrayInputStream(lines.getBytes(StandardCharsets.UTF_8)));

        assertDetectionCount(mounts.detected, DetectionType.MOUNTS_SUSPICIOUS, 1);
        assertDetectionValueContains(mounts.detected, DetectionType.MOUNTS_SUSPICIOUS, "/system");
        assertDetectionValueDoesNotContain(mounts.detected, DetectionType.MOUNTS_SUSPICIOUS, "/product/app");
        // this is not a suspicious mount point, so we don't care even if it has a suspicious mount option like noatime
        assertDetectionValueDoesNotContain(mounts.detected, DetectionType.MOUNTS_SUSPICIOUS, "/productx");
    }

    @Test
    public void testRemountStillSuspiciousOnAllowlistedNoatimeMount() throws Exception {
        String lines = "\"/dev/block/dm-3 on /product/app type ext4 (ro,seclabel,noatime,remount)\"\n";
        Mounts mounts = streamArtifact(
                Mounts::new,
                "mounts.jsonl",
                new ByteArrayInputStream(lines.getBytes(StandardCharsets.UTF_8)));

        assertDetectionCount(mounts.detected, DetectionType.MOUNTS_SUSPICIOUS, 1);
        assertDetectionValueContains(mounts.detected, DetectionType.MOUNTS_SUSPICIOUS, "/product/app");
        assertDetectionValueContains(mounts.detected, DetectionType.MOUNTS_SUSPICIOUS, "remount");
    }

    @Test
    public void testOptionsList() throws Exception {
        List<Object> parsed = streamRecords(
                Mounts::new,
                "mounts.json",
                ResourcesUtils.readResource("androidqf/mounts.json"));

        @SuppressWarnings("unchecked")
        List<String> options = (List<String>) ((Map<?, ?>) parsed.get(2)).get("options_list");
        assertTrue(options.contains("rw"));
        assertTrue(options.contains("relatime"));
    }
}

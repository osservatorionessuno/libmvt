package org.osservatorionessuno.libmvt.android.artifacts;

import org.junit.jupiter.api.Test;
import org.osservatorionessuno.libmvt.ResourcesUtils;
import org.osservatorionessuno.libmvt.common.AlertLevel;
import org.osservatorionessuno.libmvt.common.DetectionType;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.assertDetection;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.assertDetectionValueContains;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.assertDetectionValueDoesNotContain;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.loadTestIndicators;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.streamArtifact;
import static org.osservatorionessuno.libmvt.common.DetectionTestUtils.streamRecords;

public class DumpsysAppopsTest {

    @Test
    public void testParsing() throws Exception {
        List<Object> parsed = streamRecords(
                DumpsysAppops::new,
                "dumpsys.txt",
                ResourcesUtils.readResource("android_data/dumpsys_appops.txt"));
        assertEquals(14, parsed.size());

        @SuppressWarnings("unchecked")
        Map<String, Object> first = (Map<String, Object>) parsed.get(0);
        assertEquals("com.android.phone", first.get("package_name"));
        assertEquals("0", first.get("uid"));

        List<?> perms = (List<?>) first.get("permissions");
        assertEquals(1, perms.size());

        @SuppressWarnings("unchecked")
        Map<String, Object> seventh = (Map<String, Object>) parsed.get(7);
        assertEquals("com.android.shell", seventh.get("package_name"));
        assertEquals("2000", seventh.get("uid"));
        perms = (List<?>) seventh.get("permissions");
        assertEquals(4, perms.size());
        assertEquals("allow", ((Map<?, ?>) perms.get(0)).get("access"));

        @SuppressWarnings("unchecked")
        Map<String, Object> twelfth = (Map<String, Object>) parsed.get(12);
        assertEquals(4, ((List<?>) twelfth.get("permissions")).size());
    }

    @Test
    public void testRiskyPermissionAndRiskyPackage() throws Exception {
        String dumpsys = """
                DUMP OF SERVICE appops:
                  Uid 0:
                    Package com.android.phone:
                      CAMERA (allow):
                  Uid 10000:
                    Package com.example.app:
                      REQUEST_INSTALL_PACKAGES (allow):
                          Access: [top-s] 2022-02-02 23:20:13.096 (-14h43m52s765ms)
                    Package com.example.benign:
                      INTERNET (allow):
                  Uid 2000:
                    Package com.android.shell:
                      CAMERA (allow):
                          Access: [top-s] 2022-02-02 23:20:14.000 (-14h43m52s765ms)
                -------------------------------------------------------------------------------
                """;

        DumpsysAppops da = streamArtifact(
                DumpsysAppops::new,
                "dumpsys.txt",
                new ByteArrayInputStream(dumpsys.getBytes(StandardCharsets.UTF_8)),
                loadTestIndicators());

        // A risky permission on any package is a detection.
        assertDetectionValueContains(da.detected, DetectionType.APPOPS_RISKY_PERMISSION, "com.example.app");
        assertDetectionValueContains(da.detected, DetectionType.APPOPS_RISKY_PERMISSION, "REQUEST_INSTALL_PACKAGES");
        // Any permission on a risky package is a detection.
        assertDetectionValueContains(da.detected, DetectionType.APPOPS_RISKY_PERMISSION, "com.android.shell");
        assertDetectionValueContains(da.detected, DetectionType.APPOPS_RISKY_PERMISSION, "CAMERA");
        // A harmless permission on an ordinary package is not.
        assertDetectionValueDoesNotContain(da.detected, DetectionType.APPOPS_RISKY_PERMISSION, "com.example.benign");
        assertDetectionValueDoesNotContain(da.detected, DetectionType.APPOPS_RISKY_PERMISSION, "INTERNET");
    }

    @Test
    public void testIocCheck() throws Exception {
        DumpsysAppops da = streamArtifact(
                DumpsysAppops::new,
                "dumpsys.txt",
                ResourcesUtils.readResource("android_data/dumpsys_appops.txt"),
                loadTestIndicators());

        assertDetectionValueContains(da.detected, DetectionType.IOC_MATCH, "com.facebook.katana");
        assertDetection(da.detected, DetectionType.APPOPS_RISKY_PERMISSION, AlertLevel.MEDIUM);
        assertDetectionValueContains(da.detected, DetectionType.APPOPS_RISKY_PERMISSION, "REQUEST_INSTALL_PACKAGES");
        assertDetectionValueContains(da.detected, DetectionType.APPOPS_RISKY_PERMISSION, "2022-02-02 23:20:13.096");

        List<String> appopsTimestamps = da.detected.stream()
                .filter(d -> DetectionType.APPOPS_RISKY_PERMISSION.getId().equals(d.getId()))
                .map(d -> d.getValue().size() > 3 ? d.getValue().get(3) : "")
                .filter(ts -> !ts.isEmpty())
                .toList();
        List<String> sorted = appopsTimestamps.stream().sorted().toList();
        // yyyy-MM-dd HH:mm:ss.SSS sorts chronologically as plain strings
        assertEquals(sorted, appopsTimestamps, "APPOPS detections must be ordered by timestamp");
    }
}

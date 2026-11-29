package org.osservatorionessuno.libmvt.ios.sysdiagnose.parse

import org.osservatorionessuno.libmvt.common.Indicators
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class SysdiagnoseParsersTest {

    @Test
    fun systemVersion_parsesXmlPlist() {
        val xml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <plist version="1.0">
            <dict>
              <key>ProductVersion</key>
              <string>17.4.1</string>
              <key>ProductBuildVersion</key>
              <string>21E236</string>
              <key>ProductName</key>
              <string>iPhone OS</string>
            </dict>
            </plist>
        """.trimIndent()
        val rec = SystemVersionParser.parseXml(xml)
        assertEquals("17.4.1", rec.productVersion)
        assertEquals("21E236", rec.productBuildVersion)
        assertEquals("iPhone OS", rec.productName)
    }

    @Test
    fun sysdiagnoseInfo_parsesRemotectlDumpstate() {
        val content = """
            ProductName => iPhone OS
            ProductType => iPad19,1
            SerialNumber => JVNYV6R44X
            OSVersion => 27.2.1
            RegionCode => TY
            BuildVersion => 24B8156 -
        """.trimIndent()
        val rec = SysdiagnoseInfoParser.parse(content)
        assertEquals("iPhone OS", rec.productName)
        assertEquals("iPad19,1", rec.productType)
        assertEquals("JVNYV6R44X", rec.serialNumber)
        assertEquals("27.2.1", rec.osVersion)
        assertEquals("TY", rec.regionCode)
        assertEquals("24B8156", rec.buildVersion)
    }

    @Test
    fun mobileInstallation_extractsBundleId() {
        val rec = MobileInstallationParser.parseLine(
            "MI: Installing com.example.malware at /private/var/containers/Bundle/Application/UUID/App.app",
        )
        assertNotNull(rec)
        assertEquals("com.example.malware", rec.bundleId)
        assertTrue(rec.path!!.startsWith("/private/var/"))
    }

    @Test
    fun shutdownLog_emitsClientsAndMatchesIoc() {
        val content = """
            remaining client pid: 123 ( /usr/libexec/evilagent )
            SIGTERM: [1700000000]
        """.trimIndent()
        val records = ShutdownLogParser.parse(content)
        assertEquals(1, records.size)
        assertEquals("123", records[0].pid)
        assertEquals("/usr/libexec/evilagent", records[0].client)

        val indicators = Indicators()
        indicators.addKeyword(IndicatorType.PROCESS, "evilagent", "test-family")
        val hits = indicators.matchString("evilagent", IndicatorType.PROCESS)
        assertEquals(1, hits.size)
        assertEquals("test-family", hits[0].value[0])
    }

    @Test
    fun crashReports_parsesProcName() {
        val ips = """
            {
              "procName":"suspiciousd",
              "path":"/private/var/db/suspiciousd"
            }
        """.trimIndent()
        val rec = CrashReportsParser.parse(ips)
        assertEquals("suspiciousd", rec.process)
        assertEquals("/private/var/db/suspiciousd", rec.path)
    }

    @Test
    fun processList_parsesCommand() {
        val rec = ProcessListParser.parseLine("  501  123  /usr/libexec/sharingd")
        assertNotNull(rec)
        assertEquals("sharingd", rec.name)
        assertEquals("/usr/libexec/sharingd", rec.path)
    }
}

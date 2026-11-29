package org.osservatorionessuno.libmvt.ios.sysdiagnose

import org.osservatorionessuno.libmvt.common.Artifact
import org.osservatorionessuno.libmvt.common.StringResolver

abstract class SysdiagnoseArtifact : Artifact() {
    var stringResolver: StringResolver? = null

    abstract fun paths(): List<String>
}

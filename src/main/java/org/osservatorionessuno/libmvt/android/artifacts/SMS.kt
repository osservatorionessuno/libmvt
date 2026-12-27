package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput

/**
 * TODO
 */
class SMS : AndroidArtifact() {

    override fun paths(): List<String> = listOf("sms.txt")

    override fun parse(artifactInput: AbstractInput) {
    }
}

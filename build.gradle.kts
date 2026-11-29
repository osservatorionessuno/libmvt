plugins {
    alias(libs.plugins.kotlin.multiplatform)
}

group = "org.osservatorionessuno"
version = "0.4.3"

val generatedSourcesDir = layout.buildDirectory.dir("generated/sources/buildInfo/kotlin")

repositories {
    mavenCentral()
    google()
    maven("https://jitpack.io")
}

kotlin {
    jvm {
        compilations.all {
            compileTaskProvider.configure {
                compilerOptions {
                    jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
                }
            }
        }
        testRuns["test"].executionTask.configure {
            useJUnitPlatform()
            testLogging {
                showStandardStreams = true
            }
        }
        binaries {
            executable {
                mainClass.set("org.osservatorionessuno.Main")
            }
        }
    }

    listOf(iosArm64(), iosSimulatorArm64()).forEach { target ->
        target.binaries.framework {
            baseName = "libmvt"
            isStatic = true
        }
    }

    sourceSets {
        commonMain.dependencies {
        }
        commonTest.dependencies {
            implementation(libs.kotlin.test)
        }
        val jvmMain by getting {
            dependencies {
                implementation(libs.axmlprinter)
                implementation(libs.apksig)
                implementation(libs.org.json)
                implementation(libs.gson)
                implementation(libs.snakeyaml)
                implementation(libs.kotlinx.cli)
                implementation(libs.protobuf.javalite)
                implementation(libs.commons.compress)
            }
            kotlin.srcDir(
                files(generatedSourcesDir).builtBy("generateBuildInfo"),
            )
        }
        val jvmTest by getting {
            dependencies {
                implementation(libs.junit.jupiter)
                runtimeOnly(libs.junit.platform.launcher)
            }
        }
        // iosMain / iosArm64Main / iosSimulatorArm64Main come from the default hierarchy.
    }
}

val generateBuildInfo = tasks.register("generateBuildInfo") {
    outputs.dir(generatedSourcesDir)
    val outputDir = generatedSourcesDir.get().asFile
    val projectName = project.name
    val projectVersion = project.version.toString()
    doLast {
        val pkg = "org.osservatorionessuno"
        val pkgPath = pkg.replace('.', '/')
        val file = outputDir.resolve("$pkgPath/BuildInfo.kt")
        file.parentFile.mkdirs()
        file.writeText(
            """
            package $pkg

            object BuildInfo {
                const val NAME = "$projectName"
                const val VERSION = "$projectVersion"
            }
            """.trimIndent(),
        )
    }
}

tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompilationTask<*>>().configureEach {
    if (name.contains("jvm", ignoreCase = true) && name.contains("Main", ignoreCase = true)) {
        dependsOn(generateBuildInfo)
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(17)
}

tasks.named<Jar>("jvmJar") {
    dependsOn(generateBuildInfo)
    manifest {
        attributes(
            "Implementation-Title" to project.name,
            "Implementation-Version" to version,
        )
    }
}

tasks.withType<AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}

tasks.named("check") {
    dependsOn("jvmTest")
}

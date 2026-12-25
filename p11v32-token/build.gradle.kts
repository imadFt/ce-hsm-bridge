// SPDX-License-Identifier: LGPL-2.1-or-later
// Builds the PKCS#11 3.2 (ML-DSA) crypto token as a standalone JAR.
//
// Like the classic token module, this compiles against the libraries of an
// EJBCA CE source tree (-PceHome or CE_HOME) and bundles none of them: the
// native binding (jacknji11, JNA) and Bouncy Castle are already in the EAR.

plugins {
    `java-library`
}

val ceHome: String = (findProperty("ceHome") as String?)
    ?: System.getenv("CE_HOME")
    ?: throw GradleException("Set -PceHome=<path to an EJBCA CE source tree> or CE_HOME")

val ceLib = file("$ceHome/lib")
require(ceLib.isDirectory) { "No lib/ directory under ceHome=$ceHome" }

group = "io.github.imadft"
version = "0.1.2"

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

dependencies {
    compileOnly(fileTree(ceLib) {
        include(
            "x509-common-util-*.jar",
            "cryptotokens-api-*.jar",
            "cryptotokens-impl-*.jar",
            "jacknji11-*.jar",
            "jna-*.jar",
            "bcprov-*.jar",
            "bcutil-*.jar",
            "log4j-1.2-api-*.jar",
        )
    })

    testImplementation(fileTree(ceLib) { include("*.jar") })
    testImplementation(fileTree("$ceLib/ext") { include("junit-*.jar", "hamcrest-core-*.jar") })
}

tasks.withType<JavaCompile> {
    options.compilerArgs.add("-Xlint:all")
}

tasks.jar {
    // The same source gives the same file, byte for byte: see scripts/release.sh.
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    archiveBaseName.set("ce-hsm-bridge-p11v32-token")
    from(rootProject.file("LICENSE")) { into("META-INF") }
    from(rootProject.file("NOTICE")) { into("META-INF") }
    manifest {
        attributes(
            "Implementation-Title" to "ce-hsm-bridge PKCS#11 3.2 crypto token",
            "Implementation-Version" to project.version,
            "Bundle-License" to "LGPL-2.1-or-later",
        )
    }
}

tasks.test {
    useJUnit()
    // The test needs a PKCS#11 3.2 library with ML-DSA; see scripts/test-p11v32.sh.
    val softhsmDir = layout.buildDirectory.dir("softhsm")
    environment("SOFTHSM2_CONF", softhsmDir.get().file("softhsm2.conf").asFile.absolutePath)
    systemProperty("softhsm.dir", softhsmDir.get().asFile.absolutePath)
    (findProperty("pkcs11Library") as String?)?.let { systemProperty("pkcs11.library", it) }
    (findProperty("requireHsm") as String?)?.let { systemProperty("require.hsm", it) }
    testLogging {
        events("passed", "skipped", "failed")
        showStandardStreams = false
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

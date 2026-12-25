// SPDX-License-Identifier: LGPL-2.1-or-later
// Builds the PKCS#11 crypto token as a standalone JAR.
//
// The module compiles against the libraries shipped in an EJBCA CE source
// tree (they are not published to a public Maven repository). Point the build
// at such a tree with -PceHome=/path/to/ejbca-ce or the CE_HOME environment
// variable. Nothing from that tree is bundled into the resulting JAR.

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
    // Provided by the EJBCA EAR at runtime.
    compileOnly(fileTree(ceLib) {
        include(
            "x509-common-util-*.jar",
            "cryptotokens-api-*.jar",
            "commons-lang3-*.jar",
            "log4j-1.2-api-*.jar",
        )
    })

    testImplementation(fileTree(ceLib) { include("*.jar") })
    testImplementation(fileTree("$ceLib/ext") { include("junit-*.jar", "hamcrest-core-*.jar") })
}

tasks.jar {
    // The same source gives the same file, byte for byte: see scripts/release.sh.
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    archiveBaseName.set("ce-hsm-bridge-pkcs11-token")
    from(rootProject.file("LICENSE")) { into("META-INF") }
    from(rootProject.file("NOTICE")) { into("META-INF") }
    manifest {
        attributes(
            "Implementation-Title" to "ce-hsm-bridge PKCS#11 crypto token",
            "Implementation-Version" to project.version,
            "Bundle-License" to "LGPL-2.1-or-later",
        )
    }
}

tasks.test {
    useJUnit()
    // The slot handling in cryptotokens-api reaches into the JDK's PKCS#11
    // wrapper by reflection. The application server needs the same flag.
    jvmArgs("--add-exports=jdk.crypto.cryptoki/sun.security.pkcs11.wrapper=ALL-UNNAMED")
    // SoftHSM2 reads its configuration path from the environment of the
    // process that loads the library, so it must be set before the JVM starts.
    val softhsmDir = layout.buildDirectory.dir("softhsm")
    environment("SOFTHSM2_CONF", softhsmDir.get().file("softhsm2.conf").asFile.absolutePath)
    systemProperty("softhsm.dir", softhsmDir.get().asFile.absolutePath)
    (findProperty("pkcs11Library") as String?)?.let { systemProperty("pkcs11.library", it) }
    testLogging {
        events("passed", "skipped", "failed")
        showStandardStreams = false
    }
}

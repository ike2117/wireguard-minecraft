import java.io.File
import java.net.URI
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.zip.ZipFile
import org.gradle.jvm.tasks.Jar

plugins {
    java
}

val projectGroup = project.property("group").toString()
val modVersion = project.property("mod_version").toString()
val targetJavaVersion = project.property("target_java_version").toString().toInt()
val wireproxyVersion = (project.findProperty("wireproxyVersion")?.toString() ?: "1.1.3").removePrefix("v")
val bundleWireProxy = project.findProperty("bundleWireProxy")?.toString()?.toBoolean() ?: false

allprojects {
    group = projectGroup
    version = modVersion

    repositories {
        mavenCentral()
        maven("https://maven.fabricmc.net/") { name = "Fabric" }
        maven("https://libraries.minecraft.net/") {
            name = "Mojang"
            content { includeGroup("com.mojang") }
        }
        maven("https://repo.papermc.io/repository/maven-public/") { name = "PaperMC" }
    }
}

subprojects {
    apply(plugin = "java-library")

    java {
        withSourcesJar()
    }

    tasks.withType<JavaCompile>().configureEach {
        options.encoding = "UTF-8"
        options.release.set(targetJavaVersion)
    }

    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
    }
}

val wireproxyDownloadDir = layout.buildDirectory.dir("wireproxy-downloads/$wireproxyVersion")
val wireproxyResourcesDir = layout.buildDirectory.dir("wireproxy-resources")

data class WireProxyTarget(
    val platformDir: String,
    val archiveName: String,
    val binaryName: String,
)

val wireproxyTargets = listOf(
    WireProxyTarget("linux-amd64", "wireproxy_linux_amd64.tar.gz", "wireproxy"),
    WireProxyTarget("linux-arm64", "wireproxy_linux_arm64.tar.gz", "wireproxy"),
    WireProxyTarget("windows-amd64", "wireproxy_windows_amd64.tar.gz", "wireproxy.exe"),
)

fun sha256Hex(file: File): String {
    val digest = MessageDigest.getInstance("SHA-256")
    file.inputStream().use { input ->
        val buf = ByteArray(8192)
        while (true) {
            val n = input.read(buf)
            if (n == -1) break
            digest.update(buf, 0, n)
        }
    }
    return digest.digest().joinToString("") { "%02x".format(it) }
}

fun downloadFile(url: String, dest: File) {
    dest.parentFile.mkdirs()
    val conn = URI(url).toURL().openConnection()
    conn.connectTimeout = 30_000
    conn.readTimeout = 60_000
    conn.setRequestProperty("User-Agent", "wireguard-minecraft-gradle")
    // Download beside the target so an interrupted transfer is never mistaken for a cached file.
    val partial = File(dest.parentFile, "${dest.name}.part")
    conn.getInputStream().use { input ->
        partial.outputStream().use { output ->
            input.copyTo(output)
        }
    }
    Files.move(partial.toPath(), dest.toPath(), StandardCopyOption.REPLACE_EXISTING)
}

val fetchWireProxyBinaries = tasks.register("fetchWireProxyBinaries") {
    group = "build"
    description = "Downloads official wireproxy v$wireproxyVersion release archives, verifies checksums, and stages /bin/<os>-<arch>/ resources."
    inputs.property("wireproxyVersion", wireproxyVersion)
    outputs.dir(wireproxyResourcesDir)

    doLast {
        val baseUrl = "https://github.com/windtf/wireproxy/releases/download/v$wireproxyVersion"
        val dlDir = wireproxyDownloadDir.get().asFile
        val outBase = wireproxyResourcesDir.get().asFile
        dlDir.mkdirs()
        outBase.mkdirs()

        val checksumsFile = File(dlDir, "checksums.txt")
        if (!checksumsFile.exists()) {
            logger.lifecycle("Downloading wireproxy v$wireproxyVersion checksums.txt...")
            downloadFile("$baseUrl/checksums.txt", checksumsFile)
        }

        val expectedChecksums = checksumsFile.readLines()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .associate { line ->
                val parts = line.split(Regex("\\s+"), limit = 2)
                require(parts.size == 2) { "Malformed checksums.txt line: $line" }
                parts[1].trim() to parts[0].trim().lowercase()
            }

        for (target in wireproxyTargets) {
            val archiveFile = File(dlDir, target.archiveName)
            val expectedArchiveSha = expectedChecksums[target.archiveName]
                ?: throw GradleException("Checksum missing for ${target.archiveName} in checksums.txt")

            if (!archiveFile.exists() || sha256Hex(archiveFile) != expectedArchiveSha) {
                logger.lifecycle("Downloading ${target.archiveName} (v$wireproxyVersion)...")
                downloadFile("$baseUrl/${target.archiveName}", archiveFile)
                val actualArchiveSha = sha256Hex(archiveFile)
                if (actualArchiveSha != expectedArchiveSha) {
                    archiveFile.delete()
                    throw GradleException(
                        "SHA-256 mismatch for ${target.archiveName}: expected $expectedArchiveSha, got $actualArchiveSha"
                    )
                }
            }

            val destDir = File(outBase, "bin/${target.platformDir}")
            destDir.mkdirs()
            val destBinary = File(destDir, target.binaryName)

            val matched = tarTree(resources.gzip(archiveFile)).matching {
                include("**/${target.binaryName}")
                include(target.binaryName)
            }.files.firstOrNull()
                ?: throw GradleException("Binary '${target.binaryName}' not found inside ${target.archiveName}")

            matched.copyTo(destBinary, overwrite = true)
            val binSha = sha256Hex(destBinary)
            File(destDir, "${target.binaryName}.sha256").writeText("$binSha  ${target.binaryName}\n")
            logger.lifecycle("Staged bin/${target.platformDir}/${target.binaryName} (sha256=${binSha.take(12)}...)")
        }
    }
}

val platformModules = listOf(":core", ":fabric", ":forge", ":neoforge", ":bukkit", ":velocity")

val universalJar = tasks.register<Jar>("universalJar") {
    group = "build"
    description = "Assembles a single universal JAR compatible with Fabric, Quilt, Forge, NeoForge, Bukkit/Spigot/Paper/Folia, and Velocity."
    archiveBaseName.set("wireguard-minecraft")
    archiveClassifier.set("universal")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE

    from(rootProject.files("LICENSE", "THIRD_PARTY_NOTICES.txt")) { into("META-INF") }

    platformModules.forEach { modulePath ->
        val sub = project(modulePath)
        dependsOn(sub.tasks.named("classes"))
        from(sub.extensions.getByType<SourceSetContainer>().named("main").map { it.output })
    }

    if (bundleWireProxy) {
        dependsOn(fetchWireProxyBinaries)
        from(wireproxyResourcesDir)
    }

    manifest {
        attributes(
            "Implementation-Title" to "WireGuard Minecraft",
            "Implementation-Version" to modVersion,
            "Automatic-Module-Name" to "com.github.ike2117.wireguard",
        )
    }
}

val verifyUniversalJar = tasks.register("verifyUniversalJar") {
    group = "verification"
    description = "Verifies universal JAR contains all platform descriptors, zero stub leakage, and Java 17 bytecode."
    dependsOn(universalJar)

    doLast {
        val jarFile = universalJar.get().archiveFile.get().asFile
        require(jarFile.exists()) { "Universal JAR not found: $jarFile" }

        val requiredEntries = mutableSetOf(
            "fabric.mod.json",
            "META-INF/mods.toml",
            "META-INF/neoforge.mods.toml",
            "plugin.yml",
            "velocity-plugin.json",
            "com/github/ike2117/wireguard/WireProxyManager.class",
            "com/github/ike2117/wireguard/binary/BinaryExtractor.class",
            "com/github/ike2117/wireguard/config/WireProxyConfigManager.class",
            "com/github/ike2117/wireguard/command/WireGuardCommandHandler.class",
            "com/github/ike2117/wireguard/fabric/FabricWireGuardBootstrap.class",
            "com/github/ike2117/wireguard/forge/ForgeWireGuardBootstrap.class",
            "com/github/ike2117/wireguard/neoforge/NeoForgeWireGuardBootstrap.class",
            "com/github/ike2117/wireguard/bukkit/BukkitWireGuardBootstrap.class",
            "com/github/ike2117/wireguard/velocity/VelocityWireGuardBootstrap.class",
            "com/github/ike2117/wireguard/velocity/VelocityWireGuardCommand.class",
        )
        val bundledBinaries = listOf(
            "bin/linux-amd64/wireproxy",
            "bin/linux-arm64/wireproxy",
            "bin/windows-amd64/wireproxy.exe",
        )
        if (bundleWireProxy) {
            for (bin in bundledBinaries) {
                requiredEntries.add(bin)
                requiredEntries.add("$bin.sha256")
            }
        }

        val found = mutableSetOf<String>()
        ZipFile(jarFile).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                val name = entry.name
                found.add(name)

                if (name.startsWith("net/minecraftforge/")
                    || name.startsWith("net/neoforged/")
                    || name.startsWith("com/velocitypowered/")
                    || name.startsWith("com/google/inject/")
                    || name.startsWith("net/kyori/")
                    || name.startsWith("org/slf4j/")
                    || name.startsWith("net/fabricmc/")
                    || name.startsWith("org/bukkit/")
                    || name.startsWith("io/papermc/")) {
                    throw GradleException("Compile-only stub or API leaked into universal JAR: $name")
                }

                if (name.endsWith(".class")) {
                    if (!name.startsWith("com/github/ike2117/wireguard/")) {
                        throw GradleException("Unexpected third-party or stub class in universal JAR: $name")
                    }
                    zip.getInputStream(entry).use { input ->
                        val header = input.readNBytes(8)
                        require(header.size == 8) { "Truncated class file in JAR: $name" }
                        val majorVersion = ((header[6].toInt() and 0xFF) shl 8) or (header[7].toInt() and 0xFF)
                        val expectedMajor = targetJavaVersion + 44
                        if (majorVersion > expectedMajor) {
                            throw GradleException(
                                "Class $name has bytecode major version $majorVersion (expected <= $expectedMajor for Java $targetJavaVersion)"
                            )
                        }
                    }
                }
            }

            if (bundleWireProxy) {
                for (bin in bundledBinaries) {
                    val binEntry = zip.getEntry(bin)
                        ?: throw GradleException("Missing bundled binary in universal JAR: $bin")
                    val shaEntry = zip.getEntry("$bin.sha256")
                        ?: throw GradleException("Missing bundled binary checksum sidecar in universal JAR: $bin.sha256")
                    val recordedSha = zip.getInputStream(shaEntry).bufferedReader().use { it.readText() }
                        .trim().split(Regex("\\s+"), limit = 2)[0].lowercase()
                    val actualSha = zip.getInputStream(binEntry).use { input ->
                        val digest = MessageDigest.getInstance("SHA-256")
                        val buf = ByteArray(8192)
                        while (true) {
                            val n = input.read(buf)
                            if (n == -1) break
                            digest.update(buf, 0, n)
                        }
                        digest.digest().joinToString("") { "%02x".format(it) }
                    }
                    if (actualSha != recordedSha) {
                        throw GradleException(
                            "Bundled binary $bin SHA-256 mismatch inside universal JAR: expected $recordedSha, got $actualSha"
                        )
                    }
                }
            }
        }

        val missing = requiredEntries - found
        if (missing.isNotEmpty()) {
            throw GradleException("Universal JAR is missing required entries: $missing")
        }
        logger.lifecycle(
            "Verified universal JAR (${jarFile.name}, ${jarFile.length()} bytes, bundleWireProxy=$bundleWireProxy): " +
                "all platforms & Java $targetJavaVersion bytecode OK."
        )
    }
}

tasks.named("assemble") {
    dependsOn(universalJar)
}

tasks.named("check") {
    dependsOn(verifyUniversalJar)
}

tasks.named("jar") {
    enabled = false
}

import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.ZipFile
import org.gradle.jvm.tasks.Jar

plugins {
    java
}

val projectGroup = project.property("group").toString()
val modVersion = project.property("mod_version").toString()
val targetJavaVersion = project.property("target_java_version").toString().toInt()
val wireproxyCommit = project.property("wireproxy_commit").toString()
val wireproxyGoVersion = project.property("wireproxy_go_version").toString()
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

val wireproxyResourcesDir = layout.buildDirectory.dir("wireproxy-resources")
val wireproxyPatch = layout.projectDirectory.file("wireproxy/server-tunnels.patch")

data class WireProxyTarget(
    val os: String,
    val arch: String,
    val binaryName: String,
) {
    val resourcePath get() = "bin/$os-$arch/$binaryName"
}

val wireproxyTargets = listOf(
    WireProxyTarget("linux", "amd64", "wireproxy"),
    WireProxyTarget("linux", "arm64", "wireproxy"),
    WireProxyTarget("windows", "amd64", "wireproxy.exe"),
)

fun sha256Hex(input: InputStream): String {
    val digest = MessageDigest.getInstance("SHA-256")
    val buf = ByteArray(8192)
    while (true) {
        val n = input.read(buf)
        if (n == -1) break
        digest.update(buf, 0, n)
    }
    return digest.digest().joinToString("") { "%02x".format(it) }
}

/** Starts a build tool whose result does not depend on the caller's Go or Git environment. */
fun startTool(dir: File, log: File, env: Map<String, String>, vararg command: String): Process {
    // Searched here because a running Gradle daemon would use the PATH it was started with.
    val tool = System.getenv("PATH").orEmpty().split(File.pathSeparator)
        .flatMap { listOf(File(it, command[0]), File(it, "${command[0]}.exe")) }
        .firstOrNull { it.isFile && it.canExecute() }
        ?: throw GradleException("'${command[0]}' not found. Building wireproxy needs Git and Go 1.21 or newer on the PATH.")
    val builder = ProcessBuilder(tool.absolutePath, *command.drop(1).toTypedArray())
        .directory(dir).redirectErrorStream(true).redirectOutput(log)
    builder.environment().keys.removeIf {
        it in setOf(
            "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GOPRIVATE", "GONOSUMDB", "GONOSUMCHECK", "GOINSECURE",
            "GOOS", "GOARCH", "GOAMD64", "GOARM64", "GOEXPERIMENT",
        )
    }
    builder.environment().putAll(env)
    return builder.start()
}

fun finishTool(process: Process, log: File, what: String) {
    if (process.waitFor() != 0) {
        throw GradleException("$what failed:\n${log.readText()}")
    }
}

val wireproxyGoEnv = mapOf(
    "CGO_ENABLED" to "0",
    // Any Go since 1.21 downloads this exact toolchain if needed and checks it against sum.golang.org.
    "GOTOOLCHAIN" to "go$wireproxyGoVersion",
    "GOSUMDB" to "sum.golang.org",
    "GOFLAGS" to "-mod=readonly",
    "GOENV" to "off",
    "GOWORK" to "off",
)

val prepareWireProxySource = tasks.register("prepareWireProxySource") {
    description = "Checks out the pinned wireproxy commit and applies wireproxy/server-tunnels.patch."
    val sourceDir = layout.buildDirectory.dir("wireproxy-source")
    outputs.dir(sourceDir)
    // Gradle does not notice files that were added to an output directory, and Go would compile them.
    outputs.upToDateWhen { false }

    doLast {
        require(Regex("[0-9a-f]{40}").matches(wireproxyCommit)) { "wireproxyCommit must be a full commit hash" }
        val dir = sourceDir.get().asFile
        val log = temporaryDir.resolve("git.log")
        fun git(vararg args: String): String {
            finishTool(startTool(dir, log, emptyMap(), "git", *args), log, "git ${args.first()}")
            return log.readText().trim()
        }
        delete(dir) // Unlike deleteRecursively(), this does not follow symbolic links.
        dir.mkdirs()
        git("init", "--quiet")
        git("config", "core.autocrlf", "false")
        // Git checks what it receives against the commit hash.
        git("fetch", "--quiet", "--depth=1", "https://github.com/windtf/wireproxy.git", wireproxyCommit)
        git("checkout", "--quiet", "--detach", wireproxyCommit)
        val head = git("rev-parse", "HEAD")
        if (head != wireproxyCommit) {
            throw GradleException("wireproxy checkout is at $head, expected $wireproxyCommit")
        }
        git("apply", "--index", wireproxyPatch.asFile.absolutePath)
    }
}

val buildWireProxyBinaries = tasks.register("buildWireProxyBinaries") {
    group = "build"
    description = "Builds the patched wireproxy for all platforms and stages /bin/<os>-<arch>/ resources."
    inputs.files(prepareWireProxySource)
    outputs.dir(wireproxyResourcesDir)
    outputs.upToDateWhen { false } // As above. Go's own cache keeps this fast.

    doLast {
        val source = prepareWireProxySource.get().outputs.files.singleFile
        val outBase = wireproxyResourcesDir.get().asFile
        delete(outBase)
        // Go checks downloads against go.sum, but not modules that it unpacked earlier.
        for (command in listOf("download", "verify")) {
            val log = temporaryDir.resolve("go-mod-$command.log")
            finishTool(startTool(source, log, wireproxyGoEnv, "go", "mod", command), log, "go mod $command")
        }
        val builds = wireproxyTargets.map { target ->
            val binary = outBase.resolve(target.resourcePath)
            binary.parentFile.mkdirs()
            val log = temporaryDir.resolve("go-${target.os}-${target.arch}.log")
            val process = startTool(
                source, log, wireproxyGoEnv + mapOf("GOOS" to target.os, "GOARCH" to target.arch),
                "go", "build", "-trimpath", "-buildvcs=false",
                "-ldflags=-s -w -X main.version=${wireproxyCommit.take(12)}+server-tunnels",
                "-o", binary.absolutePath, "./cmd/wireproxy",
            )
            Triple(target, process, log)
        }
        for ((target, process, log) in builds) {
            finishTool(process, log, "Building wireproxy for ${target.os}-${target.arch}")
            val binary = outBase.resolve(target.resourcePath)
            val sha = binary.inputStream().use { sha256Hex(it) }
            File("$binary.sha256").writeText("$sha  ${target.binaryName}\n")
            logger.lifecycle("Staged ${target.resourcePath} (sha256=${sha.take(12)}...)")
        }
    }
}

tasks.register("testWireProxy") {
    group = "verification"
    description = "Runs go vet and the Go tests of the patched wireproxy."
    inputs.files(prepareWireProxySource)

    doLast {
        val source = prepareWireProxySource.get().outputs.files.singleFile
        val runs = listOf(
            Triple("go vet", emptyMap(), arrayOf("go", "vet", "./...")),
            Triple("go vet for Windows", mapOf("GOOS" to "windows"), arrayOf("go", "vet", "./...")),
            Triple("go test", emptyMap(), arrayOf("go", "test", "-count=1", "./...")),
        ).mapIndexed { i, (what, env, command) ->
            val log = temporaryDir.resolve("$i.log")
            Triple(what, startTool(source, log, wireproxyGoEnv + env, *command), log)
        }
        for ((what, process, log) in runs) {
            finishTool(process, log, what)
            logger.lifecycle("$what passed. ${log.readText().trim()}")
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
        dependsOn(buildWireProxyBinaries)
        from(wireproxyResourcesDir) {
            include(wireproxyTargets.flatMap { listOf(it.resourcePath, "${it.resourcePath}.sha256") })
        }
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
            "com/github/ike2117/wireguard/bukkit/BukkitRttCommand.class",
            "com/github/ike2117/wireguard/velocity/VelocityWireGuardBootstrap.class",
            "com/github/ike2117/wireguard/velocity/VelocityWireGuardCommand.class",
            "com/github/ike2117/wireguard/velocity/VelocityRttCommand.class",
        )
        val bundledBinaries = wireproxyTargets.map { it.resourcePath }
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
                if (name.startsWith("bin/") && !entry.isDirectory && name !in requiredEntries) {
                    throw GradleException("Unexpected file next to the bundled binaries in universal JAR: $name")
                }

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
                    val binary = zip.getInputStream(binEntry).use { it.readBytes() }
                    val actualSha = sha256Hex(binary.inputStream())
                    if (actualSha != recordedSha) {
                        throw GradleException(
                            "Bundled binary $bin SHA-256 mismatch inside universal JAR: expected $recordedSha, got $actualSha"
                        )
                    }
                    // A wireproxy without the patch would silently ignore [UDPServerTunnel], and not start with --rtt-stdio.
                    val text = String(binary, Charsets.ISO_8859_1)
                    if (listOf("UDPServerTunnel listening on", "rtt-stdio").any { it !in text }) {
                        throw GradleException("Bundled binary $bin was built without wireproxy/server-tunnels.patch")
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

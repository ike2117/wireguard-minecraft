import java.util.zip.ZipFile
import org.gradle.jvm.tasks.Jar

plugins {
    java
}

val projectGroup = project.property("group").toString()
val modVersion = project.property("mod_version").toString()
val targetJavaVersion = project.property("target_java_version").toString().toInt()

allprojects {
    group = projectGroup
    version = modVersion

    repositories {
        mavenCentral()
        maven("https://maven.fabricmc.net/") { name = "Fabric" }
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

val platformModules = listOf(":core", ":fabric", ":forge", ":neoforge", ":bukkit")

val universalJar = tasks.register<Jar>("universalJar") {
    group = "build"
    description = "Assembles a single universal JAR compatible with Fabric, Quilt, Forge, NeoForge, and Bukkit/Spigot/Paper/Folia."
    archiveBaseName.set("wireguard-minecraft")
    archiveClassifier.set("universal")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE

    platformModules.forEach { modulePath ->
        val sub = project(modulePath)
        dependsOn(sub.tasks.named("classes"))
        from(sub.extensions.getByType<SourceSetContainer>().named("main").map { it.output })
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

        val requiredEntries = setOf(
            "fabric.mod.json",
            "META-INF/mods.toml",
            "META-INF/neoforge.mods.toml",
            "plugin.yml",
            "com/github/ike2117/wireguard/WireGuardClient.class",
            "com/github/ike2117/wireguard/fabric/FabricWireGuardBootstrap.class",
            "com/github/ike2117/wireguard/forge/ForgeWireGuardBootstrap.class",
            "com/github/ike2117/wireguard/neoforge/NeoForgeWireGuardBootstrap.class",
            "com/github/ike2117/wireguard/bukkit/BukkitWireGuardBootstrap.class",
        )

        val found = mutableSetOf<String>()
        ZipFile(jarFile).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                val name = entry.name
                found.add(name)

                if (name.startsWith("net/minecraftforge/") || name.startsWith("net/neoforged/")) {
                    throw GradleException("Compile-only stub leaked into universal JAR: $name")
                }

                if (name.endsWith(".class")) {
                    zip.getInputStream(entry).use { input ->
                        val header = ByteArray(8)
                        val read = input.read(header)
                        require(read == 8) { "Truncated class file in JAR: $name" }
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
        }

        val missing = requiredEntries - found
        if (missing.isNotEmpty()) {
            throw GradleException("Universal JAR is missing required entries: $missing")
        }
        logger.lifecycle("Verified universal JAR (${jarFile.name}, ${jarFile.length()} bytes): all platforms & Java $targetJavaVersion bytecode OK.")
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

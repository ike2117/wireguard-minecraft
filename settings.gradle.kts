pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
        maven("https://maven.fabricmc.net/") { name = "Fabric" }
        maven("https://maven.neoforged.net/releases/") { name = "NeoForged" }
        maven("https://maven.minecraftforge.net/") { name = "Forge" }
        maven("https://repo.papermc.io/repository/maven-public/") { name = "PaperMC" }
    }
}

rootProject.name = "wireguard-minecraft"

include(
    "core",
    "fabric",
    "forge",
    "neoforge",
    "bukkit",
    "velocity",
)

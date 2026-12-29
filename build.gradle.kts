plugins {
    java
}

val projectGroup = project.property("group").toString()
val modVersion = project.property("mod_version").toString()
val javaVersion = project.property("java_version").toString().toInt()

allprojects {
    group = projectGroup
    version = modVersion

    repositories {
        mavenCentral()
    }
}

subprojects {
    apply(plugin = "java-library")

    java {
        toolchain {
            languageVersion.set(JavaLanguageVersion.of(javaVersion))
        }
        withSourcesJar()
    }

    tasks.withType<JavaCompile>().configureEach {
        options.encoding = "UTF-8"
        options.release.set(javaVersion)
    }

    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
    }
}

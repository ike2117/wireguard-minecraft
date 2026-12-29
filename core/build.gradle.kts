val junitVersion = project.property("junit_version").toString()

dependencies {
    testImplementation(platform("org.junit:junit-bom:$junitVersion"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("com.mojang:brigadier:1.0.18")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

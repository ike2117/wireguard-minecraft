val velocityApiVersion = project.property("velocity_api_version").toString()
val junitVersion = project.property("junit_version").toString()

// velocity-api pulls in velocity-brigadier, which is only ever published as 1.0.0-SNAPSHOT.
// Both are compile/test-only here and never packaged into the universal JAR.
dependencies {
    api(project(":core"))
    compileOnly("com.velocitypowered:velocity-api:$velocityApiVersion")

    testImplementation(platform("org.junit:junit-bom:$junitVersion"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("com.velocitypowered:velocity-api:$velocityApiVersion")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    // Tests build production managers that read System.getenv(); never let them reach a real tunnel.
    setEnvironment(environment.filterKeys { !it.startsWith("WG_") && it != "WIREPROXY_BIN" })
}

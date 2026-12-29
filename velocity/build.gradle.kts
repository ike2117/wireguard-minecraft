val velocityApiVersion = project.property("velocity_api_version").toString()
val junitVersion = project.property("junit_version").toString()

dependencies {
    api(project(":core"))
    compileOnly("com.velocitypowered:velocity-api:$velocityApiVersion")

    testImplementation(platform("org.junit:junit-bom:$junitVersion"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("com.velocitypowered:velocity-api:$velocityApiVersion")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

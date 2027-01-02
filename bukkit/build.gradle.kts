val paperApiVersion = project.property("paper_api_version").toString()
val mockitoVersion = project.property("mockito_version").toString()
val junitVersion = project.property("junit_version").toString()

dependencies {
    api(project(":core"))
    compileOnly("io.papermc.paper:paper-api:$paperApiVersion")

    testImplementation(platform("org.junit:junit-bom:$junitVersion"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("io.papermc.paper:paper-api:$paperApiVersion")
    testImplementation("org.mockito:mockito-core:$mockitoVersion")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

val paperApiVersion = project.property("paper_api_version").toString()

dependencies {
    api(project(":core"))
    compileOnly("io.papermc.paper:paper-api:$paperApiVersion")
}

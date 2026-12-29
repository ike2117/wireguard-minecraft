val fabricLoaderVersion = project.property("fabric_loader_version").toString()

dependencies {
    api(project(":core"))
    compileOnly("net.fabricmc:fabric-loader:$fabricLoaderVersion")
}

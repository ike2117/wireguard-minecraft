// Minimal compile-only NeoForge @Mod annotation stub kept strictly outside the packaged JAR.
val neoforgeStub = sourceSets.create("neoforgeStub")

dependencies {
    api(project(":core"))
    compileOnly(neoforgeStub.output)
}

tasks.named("compileJava") {
    dependsOn(tasks.named("compileNeoforgeStubJava"))
}

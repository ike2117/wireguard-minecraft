// Minimal compile-only Forge @Mod annotation stub kept strictly outside the packaged JAR.
val forgeStub = sourceSets.create("forgeStub")

dependencies {
    api(project(":core"))
    compileOnly(forgeStub.output)
}

tasks.named("compileJava") {
    dependsOn(tasks.named("compileForgeStubJava"))
}

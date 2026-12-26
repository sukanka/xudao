import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val debugJniDir = rootProject.file(
    providers.gradleProperty("xudaoJniDir").getOrElse("../target/android/jniLibs"),
)
val releaseAbis = listOf("arm64-v8a", "armeabi-v7a", "x86_64")
val debugAbis = (releaseAbis + "x86").filter { abi ->
    debugJniDir.resolve("$abi/libxudao_android.so").isFile
}

android {
    namespace = "io.xudao.android.app"
    compileSdk = 36

    defaultConfig {
        applicationId = "io.xudao.android"
        minSdk = 34
        targetSdk = 36
        versionCode = 10
        versionName = "0.2.11"
    }

    // AndroidX also ships native code. Only advertise ABIs with a matching engine.
    buildTypes {
        getByName("debug").ndk.abiFilters += debugAbis
        getByName("release").ndk.abiFilters += releaseAbis
    }

    sourceSets.getByName("debug").jniLibs.srcDir(debugJniDir)

    packaging.jniLibs {
        useLegacyPackaging = false
        keepDebugSymbols += "**/libxudao_android.so"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
    }
}

// CI consumes this local manifest before assembly. Gradle cache paths must stay out of assets.
tasks.register("collectDebugNoticesInputs") {
    val artifacts = configurations.getByName("debugRuntimeClasspath").incoming.artifactView {
        componentFilter { it is ModuleComponentIdentifier }
    }.artifacts
    val entries = artifacts.resolvedArtifacts.map { resolved ->
        resolved.map { artifact ->
            val id = artifact.id.componentIdentifier as ModuleComponentIdentifier
            "${id.group}:${id.module}:${id.version}\t${artifact.file.absolutePath}"
        }.sorted().joinToString("\n")
    }
    val manifest = layout.buildDirectory.file("debug-notices.tsv")
    inputs.property("entries", entries)
    outputs.file(manifest)
    doLast { manifest.get().asFile.writeText(entries.get()) }
}

abstract class GenerateLicenseAssets : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val licenses: ConfigurableFileCollection

    @get:OutputDirectory
    abstract val outputDirectory: DirectoryProperty

    @get:Inject
    abstract val fileSystem: FileSystemOperations

    @TaskAction
    fun generate() {
        fileSystem.sync {
            from(licenses) { into("xudao/licenses") }
            into(outputDirectory)
        }
    }
}

androidComponents {
    onVariants(selector().withBuildType("debug")) { variant ->
        val prepareDebugLicense = tasks.register<GenerateLicenseAssets>("prepareDebugLicense") {
            licenses.from(rootProject.file("../LICENSE"))
            providers.gradleProperty("xudaoNativeBundle").orNull?.let { bundle ->
                licenses.from(rootProject.file(bundle).resolve("assets/xudao/licenses/THIRD-PARTY-NOTICES.txt"))
            }
        }
        variant.sources.assets?.addGeneratedSourceDirectory(prepareDebugLicense, GenerateLicenseAssets::outputDirectory)
    }
}

// Keep compilation and JVM tests independent of the external native build.
val verifyDebugJni by tasks.registering {
    val directory = debugJniDir
    val abis = debugAbis
    doLast {
        check(abis.isNotEmpty()) {
            "Missing <abi>/libxudao_android.so in $directory. " +
                "Pass -PxudaoJniDir=/absolute/path/to/jniLibs or run from the repository root: " +
                "cargo ndk --platform 34 -t arm64-v8a -o target/android/jniLibs " +
                "build --locked -p xudao-android --features jni"
        }
    }
}

val verifyReleaseBundle by tasks.registering {
    // :vpn validates and contributes the release libraries and license assets.
    val bundle = providers.gradleProperty("xudaoNativeBundle")
    doLast {
        check(bundle.isPresent) {
            "Release APKs require -PxudaoNativeBundle=/absolute/path/to/bundle. See docs/android-service.md."
        }
    }
}

tasks.configureEach {
    when (name) {
        "mergeDebugNativeLibs" -> dependsOn(verifyDebugJni)
        "mergeReleaseNativeLibs" -> dependsOn(verifyReleaseBundle)
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(project(":vpn"))
    implementation(platform("androidx.compose:compose-bom:2025.10.01"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.activity:activity-compose:1.11.0")

    val lifecycle = "2.9.4"
    implementation("androidx.lifecycle:lifecycle-runtime-compose:$lifecycle")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:$lifecycle")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:$lifecycle")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:$lifecycle")
    implementation("androidx.datastore:datastore-preferences:1.1.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20250517")
}

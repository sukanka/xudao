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

val debugLicenseDir = layout.buildDirectory.dir("generated/assets/debugLicense")
val prepareDebugLicense by tasks.registering(Sync::class) {
    from(rootProject.file("../LICENSE")) { into("xudao/licenses") }
    into(debugLicenseDir)
}

android {
    namespace = "io.xudao.android.app"
    compileSdk = 36

    defaultConfig {
        applicationId = "io.xudao.android"
        minSdk = 24
        targetSdk = 36
        versionCode = 1
        versionName = "0.2.2"
    }

    // AndroidX also ships native code. Only advertise ABIs with a matching engine.
    buildTypes {
        getByName("debug").ndk.abiFilters += debugAbis
        getByName("release").ndk.abiFilters += releaseAbis
    }

    sourceSets.getByName("debug") {
        jniLibs.srcDir(debugJniDir)
        assets.srcDir(debugLicenseDir)
    }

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

// Keep compilation and JVM tests independent of the external native build.
val verifyDebugJni by tasks.registering {
    val directory = debugJniDir
    val abis = debugAbis
    doLast {
        check(abis.isNotEmpty()) {
            "Missing <abi>/libxudao_android.so in $directory. " +
                "Pass -PxudaoJniDir=/absolute/path/to/jniLibs or run from the repository root: " +
                "cargo ndk --platform 24 -t arm64-v8a -o target/android/jniLibs " +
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
        "mergeDebugAssets" -> dependsOn(prepareDebugLicense)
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

import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

val debugJniDir = rootProject.file(
    providers.gradleProperty("xudaoJniDir").getOrElse("../target/android/jniLibs"),
)
val debugAbis = listOf("arm64-v8a", "armeabi-v7a", "x86_64").filter { abi ->
    debugJniDir.resolve("$abi/libxudao_android.so").isFile
}

android {
    namespace = "io.xudao.android"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
        testInstrumentationRunner = "io.xudao.vpntest.ServiceForwardingTest"
        consumerProguardFiles("consumer-rules.pro")
    }

    // :app owns the debug JNI tree. The self-instrumenting test APK gets its
    // own copy from the androidTest source set so neither has two owners.
    sourceSets.getByName("androidTest").jniLibs.srcDir(debugJniDir)
    buildTypes.getByName("debug").ndk.abiFilters += debugAbis

    providers.gradleProperty("xudaoNativeBundle").orNull?.let { path ->
        val bundle = rootProject.file(path)
        val libraries = bundle.resolve("jniLibs")
        val assets = bundle.resolve("assets")
        for (abi in listOf("arm64-v8a", "armeabi-v7a", "x86_64")) {
            require(libraries.resolve("$abi/libxudao_android.so").isFile) {
                "Missing $abi/libxudao_android.so in $libraries"
            }
        }
        for (notice in listOf("LICENSE", "THIRD-PARTY-NOTICES.txt")) {
            require(assets.resolve("xudao/licenses/$notice").isFile) {
                "Missing xudao/licenses/$notice in $assets"
            }
        }
        sourceSets.getByName("release").jniLibs.srcDir(libraries)
        sourceSets.getByName("release").assets.srcDir(assets)
        // Preserve the exact release libraries validated before packaging.
        packaging.jniLibs.keepDebugSymbols.add("**/libxudao_android.so")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        buildConfig = false
    }

    testOptions {
        unitTests.isReturnDefaultValues = false
    }

    lint {
        abortOnError = true
        warningsAsErrors = false
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

// Keep the instrumentation APK from silently omitting the engine library.
val verifyDebugJni by tasks.registering {
    val directory = debugJniDir
    val abis = debugAbis
    doLast {
        check(abis.isNotEmpty()) {
            "Missing <abi>/libxudao_android.so in $directory. " +
                "Pass -PxudaoJniDir=/absolute/path/to/jniLibs or run from the repository root: " +
                "cargo ndk --platform 24 -t x86_64 -o target/android/jniLibs " +
                "build --locked -p xudao-android --features jni"
        }
    }
}

tasks.configureEach {
    when (name) {
        "mergeDebugAndroidTestNativeLibs", "assembleDebugAndroidTest" ->
            dependsOn(verifyDebugJni)
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
}

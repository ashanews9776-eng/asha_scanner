import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

// Default to ARM device ABIs so universal release APKs don't carry ~75 MB of
// emulator-only x86/x86_64 native binaries. Pass -PtargetAbi=arm64-v8a,armeabi-v7a,x86_64
// when building for an x86_64 emulator.
val targetAbis = (project.findProperty("targetAbi") as String?)
    ?.split(',')
    ?.map(String::trim)
    ?.filter(String::isNotEmpty)
    ?: listOf("arm64-v8a", "armeabi-v7a")

android {
    namespace = "com.ahoura.asha_scanner_ip"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.ahoura.asha_scanner_ip"
        minSdk = 26
        targetSdk = 37
        versionCode = 25
        versionName = "0.10.2"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    androidResources {
        // Strip ~80 unused AndroidX/Material3 locale tables; the app is EN + FA only.
        localeFilters += listOf("en", "fa")
    }

    splits {
        abi {
            isEnable = true
            reset()
            include(*targetAbis.toTypedArray())
            isUniversalApk = true
        }
    }

    signingConfigs {
        create("release") {
            val properties = Properties()
            val propertiesFile = rootProject.file("local.properties")
            if (propertiesFile.exists()) {
                properties.load(propertiesFile.inputStream())
            }

            // Priority: Env variables (for CI) > local.properties (for Local)
            val keystorePath = System.getenv("KEYSTORE_PATH") ?: "release-key.jks"
            val keystorePassword = System.getenv("KEYSTORE_PASSWORD") ?: properties.getProperty("keystore.password")
            val alias = System.getenv("KEY_ALIAS") ?: properties.getProperty("key.alias")
            val kPassword = System.getenv("KEY_PASSWORD") ?: properties.getProperty("key.password")

            val keyFile = file(keystorePath).let { if (it.exists()) it else rootProject.file(keystorePath) }
            if (keyFile.exists() && keyFile.length() > 500 && keystorePassword != null && alias != null && kPassword != null) {
                storeFile = keyFile
                storePassword = keystorePassword
                keyAlias = alias
                keyPassword = kPassword
            }
        }
    }

    buildTypes {
        release {
            val releaseSigningConfig = signingConfigs.getByName("release")
            if (releaseSigningConfig.storeFile != null) {
                signingConfig = releaseSigningConfig
            }
            // R8 full mode: shrink + obfuscate + optimize code, and strip unused
            // resources (was disabled, inflating the APK and skipping runtime opts).
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    packaging {
        jniLibs {
            useLegacyPackaging = true
            // Exclude ABIs not in targetAbis (e.g. x86 shipped inside psiphontunnel AAR,
            // and x86_64 by default) so the universal APK stays strictly ARM-only.
            val allKnownAbis = listOf("arm64-v8a", "armeabi-v7a", "x86", "x86_64")
            allKnownAbis.filterNot { it in targetAbis }.forEach { excludedAbi ->
                excludes += "**/lib/$excludedAbi/**"
                excludes += "lib/$excludedAbi/**"
            }
        }
    }
}

dependencies {
    implementation(fileTree(mapOf("dir" to "libs", "include" to listOf("*.aar", "*.jar"))))
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.androidx.datastore.preferences)
    implementation(libs.lottie.compose)
    implementation(libs.zxing.core)
    testImplementation(libs.junit)
    testImplementation(libs.org.json)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
    debugImplementation(libs.androidx.compose.ui.tooling)
}

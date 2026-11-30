plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.ksp)
}

android {
    namespace = "com.phishguard.aegis"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.phishguard.aegis"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "1.0.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    // Release signing is env-provided only — never commit keystores or
    // passwords. All four PHISHGUARD_KEYSTORE_* variables must be set to
    // sign; none set → unsigned release; a partial set fails the build
    // loudly so a half-signed artifact can never be mistaken for release.
    val signingEnv = listOf(
        "PHISHGUARD_KEYSTORE_PATH",
        "PHISHGUARD_KEYSTORE_PASSWORD",
        "PHISHGUARD_KEY_ALIAS",
        "PHISHGUARD_KEY_PASSWORD",
    ).map { System.getenv(it) }
    val signingComplete = signingEnv.all { !it.isNullOrBlank() }
    if (signingEnv.any { !it.isNullOrBlank() } && !signingComplete) {
        throw GradleException(
            "Incomplete release signing configuration: set ALL of " +
                "PHISHGUARD_KEYSTORE_PATH, PHISHGUARD_KEYSTORE_PASSWORD, " +
                "PHISHGUARD_KEY_ALIAS, PHISHGUARD_KEY_PASSWORD — or none of them."
        )
    }
    signingConfigs {
        create("release") {
            if (signingComplete) {
                val ksFile = file(signingEnv[0]!!)
                if (!ksFile.exists()) {
                    throw GradleException(
                        "PHISHGUARD_KEYSTORE_PATH does not point to a file: ${signingEnv[0]}"
                    )
                }
                storeFile = ksFile
                storePassword = signingEnv[1]
                keyAlias = signingEnv[2]
                keyPassword = signingEnv[3]
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            if (signingComplete) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
        debug {
            applicationIdSuffix = ".debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlin {
        compilerOptions {
            jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true  // M24: BuildConfig.DEBUG gates cleartext-LAN backend URLs
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)
    implementation(libs.androidx.navigation.compose)

    implementation(libs.retrofit)
    implementation(libs.retrofit.kotlinx.serialization)
    implementation(libs.okhttp)
    implementation(libs.okhttp.logging)
    implementation(libs.kotlinx.serialization.json)

    implementation(libs.room.runtime)
    implementation(libs.room.ktx)
    ksp(libs.room.compiler)

    implementation(libs.kotlinx.coroutines.android)

    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.mlkit.barcode.scanning)

    debugImplementation(libs.androidx.compose.ui.tooling)
    debugImplementation(libs.androidx.compose.ui.test.manifest)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.mockwebserver)

    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
}



import java.util.Properties

plugins {
    id("com.android.application")
    id("kotlin-android")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

// Release signing (issue #67): real signing when a keystore is
// configured, debug signing (with a loud warning) otherwise, so
// `flutter run --release` keeps working for contributors.
// Configuration, either:
//   mobile/android/key.properties (gitignored) with storeFile,
//   storePassword, keyAlias, keyPassword — see docs/mobile.md; or
//   env ANDROID_KEYSTORE_PATH / ANDROID_KEYSTORE_PASSWORD /
//   ANDROID_KEY_ALIAS / ANDROID_KEY_PASSWORD (CI secrets).
// A configured-but-broken keystore fails the build; it never
// silently falls back to the debug key.
val keyProperties = Properties()
val keyPropertiesFile = rootProject.file("key.properties")
if (keyPropertiesFile.exists()) {
    keyPropertiesFile.inputStream().use { keyProperties.load(it) }
}
fun signingValue(property: String, env: String): String? =
    keyProperties.getProperty(property) ?: System.getenv(env)
val releaseStoreFile = signingValue("storeFile", "ANDROID_KEYSTORE_PATH")
val hasReleaseSigning = !releaseStoreFile.isNullOrBlank()

android {
    namespace = "app.veyhost.mobile"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    kotlinOptions {
        jvmTarget = JavaVersion.VERSION_11.toString()
    }

    defaultConfig {
        applicationId = "app.veyhost.mobile"
        minSdk = flutter.minSdkVersion
        targetSdk = flutter.targetSdkVersion
        // From mobile/pubspec.yaml via Flutter; the name part must
        // equal the root Cargo.toml version (scripts/check-version.py).
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseStoreFile!!)
                storePassword = signingValue("storePassword", "ANDROID_KEYSTORE_PASSWORD")
                keyAlias = signingValue("keyAlias", "ANDROID_KEY_ALIAS")
                keyPassword = signingValue("keyPassword", "ANDROID_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            signingConfig = if (hasReleaseSigning) {
                signingConfigs.getByName("release")
            } else {
                logger.warn(
                    "WARNING: no Android release keystore configured; " +
                        "signing with the DEBUG key. This APK is not " +
                        "store-ready and may not upgrade in place. " +
                        "See docs/mobile.md (release signing).")
                signingConfigs.getByName("debug")
            }
            // Audit section 2.6: shrink/obfuscate release APK. Flutter's
            // Dart AOT code is unaffected; this trims Java/Kotlin + resources.
            isMinifyEnabled = true
            isShrinkResources = true
        }
    }
}

flutter {
    source = "../.."
}

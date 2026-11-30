# PhishGuard Aegis — ProGuard rules
# Keep kotlinx.serialization generated serializers.
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class com.phishguard.aegis.data.api.** {
    *** Companion;
}
-keepclasseswithmembers class com.phishguard.aegis.data.api.** {
    kotlinx.serialization.KSerializer serializer(...);
}

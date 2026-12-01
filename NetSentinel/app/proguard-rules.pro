# --- kotlinx.serialization -------------------------------------------------------------------
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** { *** Companion; }
-keepclasseswithmembers class kotlinx.serialization.json.** { kotlinx.serialization.KSerializer serializer(...); }
-keep,includedescriptorclasses class com.netsentinel.**$$serializer { *; }
-keepclassmembers class com.netsentinel.** { *** Companion; }
-keepclasseswithmembers class com.netsentinel.** { kotlinx.serialization.KSerializer serializer(...); }

# --- SQLCipher (JNI) ---------------------------------------------------------------------------
-keep class net.zetetic.database.** { *; }
-keep interface net.zetetic.database.** { *; }

# --- Room ------------------------------------------------------------------------------------------
-keep class * extends androidx.room.RoomDatabase { <init>(); }

# --- Strip verbose logging in release ---------------------------------------------------------
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
}

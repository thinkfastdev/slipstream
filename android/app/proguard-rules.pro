# Keep JNI bridge and callbacks invoked from Rust (libslipstream_android.so)
-keep class com.slipstream.android.nativebridge.** { *; }
-keep interface com.slipstream.android.nativebridge.** { *; }
-keepclassmembers class * implements com.slipstream.android.nativebridge.SocketProtector {
    public boolean protect(int);
}

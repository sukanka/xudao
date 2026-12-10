# JNI entry points are resolved by symbol name, never by registration. R8 must
# keep both bridge classes, their static members, and every native method name.
-keep class io.xudao.android.NativeBridge { *; }
-keep class io.xudao.android.DescriptorBridge { *; }

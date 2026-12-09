package io.xudao.android

/**
 * JNI surface for the descriptor the native packet path owns.
 *
 * The symbols are `Java_io_xudao_android_DescriptorBridge_*`. The bridge keeps
 * one `F_DUPFD_CLOEXEC` duplicate; Kotlin keeps and closes its own
 * `ParcelFileDescriptor`. Acquire must be paired with release by the same
 * lifecycle owner, and release must happen before that owner closes its PFD.
 */
object DescriptorBridge {
    @JvmStatic
    external fun nativeAcquireDescriptor(fd: Int): Int

    @JvmStatic
    external fun nativeReleaseDescriptor(): Int
}

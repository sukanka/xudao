package io.xudao.android.app

import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import io.xudao.android.vpn.NativeErrorCode
import java.io.File
import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream

private val ownerOnly = OsConstants.S_IRUSR or OsConstants.S_IWUSR

internal fun File.checkDirectory() {
    val stat = Os.lstat(path)
    checkProfile(OsConstants.S_ISDIR(stat.st_mode) && stat.st_uid == Os.getuid(), NativeErrorCode.IO)
}

private fun StructStat.checkPrivate() {
    checkProfile(
        OsConstants.S_ISREG(st_mode) && st_uid == Os.getuid() &&
            st_mode and (OsConstants.S_IRWXG or OsConstants.S_IRWXO) == 0,
        NativeErrorCode.IO,
    )
    checkProfile(st_size in 1L..PROFILE_LIMIT.toLong(), NativeErrorCode.CONFIG)
}

internal fun File.privateStat(): StructStat = Os.lstat(path).also { it.checkPrivate() }

internal fun File.readPrivate(limit: Int): ByteArray = withPrivateFile { fd, _ ->
    FileInputStream(fd).use { it.boundedBytes(limit) }
}

internal inline fun <T> File.withPrivateFile(block: (FileDescriptor, StructStat) -> T): T {
    val fd = Os.open(path, OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW or OsConstants.O_NONBLOCK, 0)
    try {
        val stat = Os.fstat(fd)
        stat.checkPrivate()
        return block(fd, stat)
    } finally {
        // Android streams constructed from an existing descriptor borrow it.
        Os.close(fd)
    }
}

internal fun File.writeNew(bytes: ByteArray) {
    val flags = OsConstants.O_CREAT or OsConstants.O_EXCL or OsConstants.O_WRONLY or OsConstants.O_NOFOLLOW
    val fd = Os.open(path, flags, ownerOnly)
    try {
        try {
            FileOutputStream(fd).use { it.write(bytes) }
            Os.fsync(fd)
        } finally {
            Os.close(fd)
        }
    } catch (failure: Throwable) {
        delete()
        throw failure
    }
}

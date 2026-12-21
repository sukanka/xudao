package io.xudao.android.app

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import io.xudao.android.vpn.NativeErrorCode
import java.io.File
import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.UUID

private val ownerOnly = OsConstants.S_IRUSR or OsConstants.S_IWUSR

internal fun File.checkDirectory() {
    val stat = Os.lstat(path)
    checkProfile(OsConstants.S_ISDIR(stat.st_mode) && stat.st_uid == Os.getuid(), NativeErrorCode.IO)
}

private fun StructStat.isPrivateFile() = OsConstants.S_ISREG(st_mode) && st_uid == Os.getuid() &&
    st_mode and (OsConstants.S_IRWXG or OsConstants.S_IRWXO) == 0

internal fun File.isBundleDirectory(): Boolean {
    val stat = statIfPresent() ?: return false
    val permissions = OsConstants.S_IRWXU or OsConstants.S_IRWXG or OsConstants.S_IRWXO
    return OsConstants.S_ISDIR(stat.st_mode) && stat.st_uid == Os.getuid() &&
        stat.st_mode and permissions == OsConstants.S_IRWXU
}

internal fun File.isBundleFile(size: LongRange): Boolean {
    val stat = statIfPresent() ?: return false
    return stat.isPrivateFile() && stat.st_mode and OsConstants.S_IRWXU == ownerOnly && stat.st_size in size
}

internal fun File.removeStaging(): Boolean {
    if (!stagingDirectories.matches(name) || !isBundleDirectory()) return false
    // Bundles are flat. Unlink leaves (including symlinks) without descending into them.
    val children = listFiles() ?: return false
    children.forEach { it.delete() }
    return delete()
}

private fun StructStat.checkPrivate() {
    checkProfile(isPrivateFile(), NativeErrorCode.IO)
    checkProfile(st_size in 1L..PROFILE_LIMIT.toLong(), NativeErrorCode.CONFIG)
}

internal fun File.privateStat(): StructStat = Os.lstat(path).also { it.checkPrivate() }

internal fun File.statIfPresent(): StructStat? = try {
    Os.lstat(path)
} catch (error: ErrnoException) {
    if (error.errno != OsConstants.ENOENT) throw error
    null
}

internal fun File.pendingFile(extension: String) = File(this, "pending-${UUID.randomUUID()}.$extension")

internal fun File.discardPending() {
    // A crash during the first write can leave an empty file.
    if (pendingFiles.matches(name) && statIfPresent()?.isPrivateFile() == true) delete()
}

internal fun File.privateBackup(): File? {
    val backup = profileBackup
    val stat = backup.statIfPresent() ?: return null
    stat.checkPrivate()
    return backup
}

internal fun File.prepareBackup(previous: ByteArray): File {
    val backup = profileBackup
    checkProfile(backup.statIfPresent() == null, NativeErrorCode.IO)
    // Only the rename marks a complete rollback copy. Leave the live inode in place.
    val directory = parentFile ?: throw ProfileError(NativeErrorCode.IO)
    val pending = directory.pendingFile("bak")
    pending.writeNew(previous, lastModified())
    try {
        pending.renameOver(backup)
        return backup
    } finally {
        pending.delete()
    }
}

internal fun File.readPrivate(limit: Int): ByteArray = withPrivateFile { fd, stat ->
    FileInputStream(fd).use { it.exactBytes(stat.st_size.toInt(), limit) }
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

internal fun File.writeNew(bytes: ByteArray, modifiedAt: Long? = null) {
    val flags = OsConstants.O_CREAT or OsConstants.O_EXCL or OsConstants.O_WRONLY or OsConstants.O_NOFOLLOW
    val fd = Os.open(path, flags, ownerOnly)
    try {
        try {
            FileOutputStream(fd).use { it.write(bytes) }
            if (modifiedAt != null) checkProfile(setLastModified(modifiedAt), NativeErrorCode.IO)
            Os.fsync(fd)
        } finally {
            Os.close(fd)
        }
    } catch (failure: Throwable) {
        delete()
        throw failure
    }
}

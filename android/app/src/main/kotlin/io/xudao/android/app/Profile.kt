package io.xudao.android.app

import io.xudao.android.vpn.NativeErrorCode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.nio.charset.CharacterCodingException

data class Profile(
    val file: String,
    val name: String,
    val subscription: Boolean,
    val updatedAt: Long,
    val metadataAvailable: Boolean = true,
) {
    val snapshot: Boolean get() = bundleFiles.matches(file)
}

data class ImportSummary(val providers: Int, val geoFiles: Int, val exclusions: Int, val overrides: Int)

class ProfileError(val code: Int) : Exception()

internal const val PROFILE_LIMIT = 4 * 1024 * 1024
// Keep older private names discoverable without assigning them a routing policy.
internal val profileFiles = Regex("profile-(?:global-)?[a-f0-9]{32}\\.(toml|yaml|yml)")
internal val bundleDirectories = Regex("bundle-[a-f0-9]{32}")
internal val bundleFiles = Regex("${bundleDirectories.pattern}/profile\\.yaml")
internal val stagingDirectories = Regex("staging-[a-f0-9]{32}")
internal val pendingFiles = Regex("pending-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\\.(toml|yaml|yml|bak)")
private const val BACKUP_SUFFIX = ".bak"
internal val File.profileBackup get() = File(parentFile, name + BACKUP_SUFFIX)

internal fun profileNames(names: Array<String>): List<String> =
    names.map { it.removeSuffix(BACKUP_SUFFIX) }.filter(profileFiles::matches).distinct()

internal fun checkProfile(condition: Boolean, code: Int = NativeErrorCode.INVALID_ARGUMENT) {
    if (!condition) throw ProfileError(code)
}

internal suspend fun <T> profileIo(action: suspend () -> T): T = withContext(Dispatchers.IO) {
    try {
        action()
    } catch (error: Exception) {
        ensureActive()
        // Even suppressed close errors and parser causes can include credentials.
        throw ProfileError((error as? ProfileError)?.code ?: NativeErrorCode.IO)
    }
}

internal suspend fun installSubscription(
    approveGlobal: suspend () -> Boolean,
    install: suspend (globalApproved: Boolean) -> Profile?,
): Profile? = try {
    install(false)
} catch (error: ProfileError) {
    if (error.code != NativeErrorCode.SUBSCRIPTION_RULES) throw error
    // The first attempt discarded its pending file and released the storage lock.
    checkProfile(approveGlobal(), 101)
    install(true)
}

internal fun profileName(input: String): String {
    checkProfile(input.length in 1..255 && Charsets.UTF_8.newEncoder().canEncode(input))
    checkProfile(input.none { it.isISOControl() || it.category == CharCategory.FORMAT || it in "/\\:?#\u2028\u2029" })
    val name = input.trim()
    checkProfile(name.isNotEmpty() && name != "." && name != "..")
    return name
}

internal fun profileExtension(name: String): String? =
    name.substringAfterLast(".", "").lowercase().takeIf { it == "yaml" || it == "yml" || it == "toml" }

internal fun localProfileExtension(name: String): String =
    profileExtension(name) ?: throw ProfileError(NativeErrorCode.INVALID_ARGUMENT)

internal fun InputStream.boundedBytes(limit: Int = PROFILE_LIMIT): ByteArray {
    val output = ByteArrayOutputStream()
    val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
    while (true) {
        val count = read(buffer, 0, minOf(buffer.size, limit - output.size() + 1))
        if (count == -1) break
        checkProfile(count > 0 && count <= limit - output.size(), NativeErrorCode.CONFIG)
        output.write(buffer, 0, count)
    }
    checkProfile(output.size() > 0, NativeErrorCode.CONFIG)
    return output.toByteArray()
}

internal fun InputStream.exactBytes(expected: Int, limit: Int = PROFILE_LIMIT): ByteArray {
    checkProfile(expected in 1..limit && limit <= PROFILE_LIMIT, NativeErrorCode.CONFIG)
    val bytes = ByteArray(expected)
    var offset = 0
    while (offset < expected) {
        val count = read(bytes, offset, expected - offset)
        checkProfile(count > 0 && count <= expected - offset, NativeErrorCode.CONFIG)
        offset += count
    }
    // The file shrank if EOF came early, and grew if any byte trails the stat size.
    checkProfile(read() == -1, NativeErrorCode.CONFIG)
    return bytes
}

internal fun profileBytes(text: String): ByteArray {
    checkProfile(text.length in 1..PROFILE_LIMIT, NativeErrorCode.CONFIG)
    val bytes = try {
        text.encodeToByteArray(throwOnInvalidSequence = true)
    } catch (_: CharacterCodingException) {
        throw ProfileError(NativeErrorCode.CONFIG)
    }
    checkProfile(bytes.size <= PROFILE_LIMIT, NativeErrorCode.CONFIG)
    return bytes
}

internal fun File.touchIfUnchanged(previous: ByteArray, downloaded: ByteArray): Boolean {
    if (!previous.contentEquals(downloaded)) return false
    checkProfile(setLastModified(System.currentTimeMillis()), NativeErrorCode.IO)
    return true
}

// All paths are siblings. Android implements renameTo with rename(2).
internal fun File.renameOver(target: File) {
    checkProfile(renameTo(target), NativeErrorCode.IO)
}

internal fun recoverUpdate(target: File, record: File, backupOf: (File) -> File? = File::privateBackup) {
    val pending = backupOf(target)
    val saved = backupOf(record)
    if (pending != null) {
        // Consume the commit marker last so a failed restore can be retried.
        saved?.renameOver(record)
        pending.renameOver(target)
    } else if (saved != null) {
        checkProfile(saved.delete(), NativeErrorCode.IO)
    }
}

internal class ConsentRevocation(val record: File, val writeCleared: (File) -> Unit)

internal suspend fun publishUpdate(
    target: File,
    candidate: File,
    backup: File?,
    revoke: ConsentRevocation? = null,
    reload: suspend (file: String, restoring: Boolean) -> Int,
) {
    try {
        candidate.renameOver(target)
    } catch (failure: Throwable) {
        backup?.delete()
        throw failure
    }
    if (backup == null) return
    var applied = false
    var savedMetadata: File? = null
    try {
        if (revoke != null) {
            revoke.record.renameOver(revoke.record.profileBackup)
            savedMetadata = revoke.record
            revoke.writeCleared(revoke.record)
        }
        // A successful reload may drop a selected node that the new profile omits.
        val code = reload(target.name, false)
        checkProfile(code == NativeErrorCode.OK, code)
        applied = true
        checkProfile(backup.delete(), NativeErrorCode.IO)
    } catch (failure: Throwable) {
        savedMetadata?.let { it.profileBackup.renameOver(it) }
        backup.renameOver(target)
        // If committing the accepted update failed, restore the running snapshot too.
        if (applied) reload(target.name, true)
        throw failure
    }
    savedMetadata?.profileBackup?.delete()
}

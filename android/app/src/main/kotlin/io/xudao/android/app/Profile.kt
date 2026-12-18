package io.xudao.android.app

import io.xudao.android.vpn.NativeErrorCode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.nio.charset.CharacterCodingException

data class Profile(val file: String, val name: String, val subscription: Boolean, val updatedAt: Long)

class ProfileError(val code: Int) : Exception()

internal const val PROFILE_LIMIT = 4 * 1024 * 1024
internal val profileFiles = Regex("profile-[a-f0-9]{32}\\.(toml|yaml|yml)")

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

internal suspend fun publishUpdate(
    target: File,
    candidate: File,
    backup: File?,
    reload: suspend (String) -> Int,
) {
    // All paths are in one directory. Android implements renameTo with rename(2).
    if (!candidate.renameTo(target)) {
        backup?.delete()
        throw ProfileError(NativeErrorCode.IO)
    }
    if (backup == null) return
    try {
        val code = reload(target.name)
        checkProfile(code == NativeErrorCode.OK, code)
    } catch (failure: Throwable) {
        checkProfile(backup.renameTo(target), NativeErrorCode.IO)
        throw failure
    }
    backup.delete()
}

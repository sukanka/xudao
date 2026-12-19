package io.xudao.android.app

import io.xudao.android.vpn.NativeErrorCode
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.io.InputStream

class ProfileTest {
    @get:Rule val folder = TemporaryFolder()

    private fun File.copyForRollback(): File {
        val pending = folder.newFile("pending.bak")
        pending.outputStream().use { out ->
            out.write(inputStream().use { it.boundedBytes() })
            assertTrue(pending.setLastModified(lastModified()))
            out.fd.sync()
        }
        pending.renameOver(profileBackup)
        return profileBackup
    }

    @Test
    fun interruptedUpdatesUseOnlyCompleteBackupsAndOwnedPendingNames() {
        val name = "profile-" + "a".repeat(32) + ".yaml"
        val target = folder.newFile(name).apply { writeText("original") }
        val backup = target.copyForRollback()
        assertEquals("original", target.readText())
        folder.newFile("candidate.yaml").apply { writeText("replacement") }.renameOver(target)
        assertEquals("original", backup.readText())
        assertEquals(listOf(name), profileNames(arrayOf(name, backup.name, "unrelated.bak")))
        assertEquals(listOf(name), profileNames(arrayOf(backup.name)))
        backup.renameOver(target)
        assertEquals("original", target.readText())
        val pending = "pending-12345678-1234-1234-1234-123456789abc"
        assertTrue(pendingFiles.matches("$pending.bak"))
        assertTrue(pendingFiles.matches("$pending.yml"))
        assertFalse(pendingFiles.matches("pending-personal.yml"))
        assertFalse(pendingFiles.matches("$pending.yml.extra"))
        assertFalse(pendingFiles.matches(backup.name))
    }

    @Test
    fun rejectedReloadRestoresThePreviousFile() = runBlocking {
        val target = folder.newFile("active.yaml").apply { writeText("old") }
        val timestamp = target.lastModified()
        for (code in listOf(NativeErrorCode.RESTART_REQUIRED, NativeErrorCode.CONFIG, NativeErrorCode.IO)) {
            val candidate = folder.newFile("pending.yaml").apply { writeText("new") }
            val backup = target.copyForRollback()
            try {
                publishUpdate(target, candidate, backup) {
                    assertEquals(target.name, it)
                    assertEquals("new", target.readText())
                    if (code == NativeErrorCode.IO) throw IOException()
                    code
                }
                throw AssertionError("Rejected reload succeeded")
            } catch (error: Exception) {
                if (code == NativeErrorCode.IO) assertTrue(error is IOException)
                else assertEquals(code, (error as ProfileError).code)
            }
            assertEquals("old", target.readText())
            assertEquals(timestamp, target.lastModified())
            assertFalse(backup.exists())
            assertFalse(candidate.exists())
        }
    }

    @Test
    fun acceptedReloadCleansUpAndInactiveEditSkipsReload() = runBlocking {
        val target = folder.newFile("profile.toml").apply { writeText("previous") }
        val backup = target.copyForRollback()
        val candidate = folder.newFile("pending.toml").apply { writeText("one") }
        publishUpdate(target, candidate, backup) { NativeErrorCode.OK }
        assertFalse(backup.exists())
        assertEquals("one", target.readText())
        candidate.writeText("two")
        publishUpdate(target, candidate, null) { throw AssertionError("Reloaded an inactive profile") }
        assertEquals("two", target.readText())
    }

    @Test
    fun onlyIdenticalDownloadsAdvanceTheTimestampWithoutPublication() {
        val target = folder.newFile("active.yml").apply { writeText("old") }
        assertTrue(target.setLastModified(1_600_000_000_000L))
        val previous = target.readBytes()
        val timestamp = target.lastModified()
        assertFalse(target.touchIfUnchanged(previous, "new".encodeToByteArray()))
        assertEquals(timestamp, target.lastModified())
        assertTrue(target.touchIfUnchanged(previous, previous.copyOf()))
        assertTrue(target.lastModified() > timestamp)
        assertEquals("old", target.readText())
    }

    @Test
    fun unreadableMetadataFallsBackToTheGeneratedNameWithoutAUrl() {
        val file = "profile-" + "b".repeat(32) + ".toml"
        val missing = ProfileMetadata.load(file) { throw IOException("private metadata") }
        assertEquals(file, missing.name)
        assertNull(missing.url)
        val corrupt = ProfileMetadata.load(file) { byteArrayOf(1, 2, 3) }
        assertEquals(file, corrupt.name)
        assertNull(corrupt.url)
        assertThrows(ProfileError::class.java) { ProfileMetadata.load("../$file") { byteArrayOf() } }
    }

    @Test
    fun displayNamesNeverBecomeStoragePaths() {
        val file = "profile-" + "a".repeat(32) + ".yaml"
        assertTrue(profileFiles.matches(file))
        for (invalid in listOf("../" + file, "/" + file, "vpn.toml", file + ".previous", "profile-x.yaml")) {
            assertFalse(profileFiles.matches(invalid))
        }
        assertEquals("Office.toml", profileName("  Office.toml "))
        for (name in listOf(
            "", "..", "a/b", "a\\b", "\nsecret", "https://example.org", "a\u202Etxt", "a\u2028b", "\uD800", "a".repeat(256),
        )) {
            assertThrows(ProfileError::class.java) { profileName(name) }
        }
    }

    @Test
    fun localProfilesRequireASupportedExtension() {
        assertEquals("yaml", localProfileExtension("Office.yaml"))
        assertEquals("yml", localProfileExtension("Office.YML"))
        assertEquals("toml", localProfileExtension("Office.Toml"))
        for (name in listOf("Office", "Office.", "Office.yaml.txt", "Office.json")) {
            val error = assertThrows(ProfileError::class.java) { localProfileExtension(name) }
            assertEquals(NativeErrorCode.INVALID_ARGUMENT, error.code)
        }
    }

    @Test
    fun enforceBytesOnStreamsAndUtf8Edits() {
        assertEquals(PROFILE_LIMIT, ByteArray(PROFILE_LIMIT).inputStream().boundedBytes().size)
        val over = ByteArray(PROFILE_LIMIT + 10).inputStream()
        assertThrows(ProfileError::class.java) { over.boundedBytes() }
        assertEquals(9, over.available())
        val text = "é".repeat(PROFILE_LIMIT / 2)
        assertEquals(PROFILE_LIMIT, profileBytes(text).size)
        for (invalid in listOf("", "\uD800", text + "!")) {
            val error = assertThrows(ProfileError::class.java) { profileBytes(invalid) }
            assertEquals(NativeErrorCode.CONFIG, error.code)
        }
    }

    private class ChunkedInput(private val data: ByteArray, private val chunk: Int) : InputStream() {
        private var position = 0

        override fun read(): Int = if (position < data.size) data[position++].toInt() and 0xff else -1

        override fun read(target: ByteArray, offset: Int, length: Int): Int {
            if (position >= data.size) return -1
            val count = minOf(length, chunk, data.size - position)
            data.copyInto(target, offset, position, position + count)
            position += count
            return count
        }
    }

    @Test
    fun knownSizeReadsFollowTheStatSizeAndNeverExceedTheLimit() {
        val expected = 32
        val exact = ByteArray(expected) { it.toByte() }
        assertArrayEquals(exact, ChunkedInput(exact, 3).exactBytes(expected, 64))

        for (data in listOf(exact.copyOf(expected - 1), exact.copyOf(expected + 1))) {
            val error = assertThrows(ProfileError::class.java) {
                ChunkedInput(data, 4).exactBytes(expected, 64)
            }
            assertEquals(NativeErrorCode.CONFIG, error.code)
        }

        val atLimit = ByteArray(PROFILE_LIMIT)
        assertArrayEquals(atLimit, atLimit.inputStream().exactBytes(PROFILE_LIMIT, PROFILE_LIMIT))
        val oversized = assertThrows(ProfileError::class.java) {
            ByteArray(1).inputStream().exactBytes(PROFILE_LIMIT + 1, PROFILE_LIMIT)
        }
        assertEquals(NativeErrorCode.CONFIG, oversized.code)
    }

    @Test
    fun redactMessagesCausesAndSuppressedExceptions() {
        val secret = IOException("https://example.org/private")
        for (error in listOf(secret, ProfileError(NativeErrorCode.UNSUPPORTED).apply { addSuppressed(secret) })) {
            val failure = assertThrows(ProfileError::class.java) { runBlocking { profileIo<Unit> { throw error } } }
            assertEquals(if (error === secret) NativeErrorCode.IO else NativeErrorCode.UNSUPPORTED, failure.code)
            assertNull(failure.message)
            assertNull(failure.cause)
            assertTrue(failure.suppressed.isEmpty())
        }
    }
}

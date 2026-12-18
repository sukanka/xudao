package io.xudao.android.app

import io.xudao.android.vpn.NativeErrorCode
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.IOException
import java.nio.file.Files

class ProfileTest {
    @get:Rule val folder = TemporaryFolder()

    @Test
    fun rejectedReloadRestoresThePreviousFile() = runBlocking {
        val target = folder.newFile("active.yaml").apply { writeText("old") }
        val timestamp = target.lastModified()
        for (code in listOf(NativeErrorCode.RESTART_REQUIRED, NativeErrorCode.CONFIG, NativeErrorCode.IO)) {
            val candidate = folder.newFile("pending.yaml").apply { writeText("new") }
            val backup = folder.root.resolve("previous")
            Files.createLink(backup.toPath(), target.toPath())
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
        val target = folder.newFile("profile.toml")
        val backup = folder.root.resolve("previous")
        Files.createLink(backup.toPath(), target.toPath())
        val candidate = folder.newFile("pending.toml").apply { writeText("one") }
        publishUpdate(target, candidate, backup) { NativeErrorCode.OK }
        assertFalse(backup.exists())
        assertEquals("one", target.readText())
        candidate.writeText("two")
        publishUpdate(target, candidate, null) { throw AssertionError("Reloaded an inactive profile") }
        assertEquals("two", target.readText())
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

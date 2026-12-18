package io.xudao.android.app

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import android.system.Os
import android.system.OsConstants
import io.xudao.android.vpn.NativeErrorCode
import io.xudao.android.vpn.XudaoVpnControl
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.future.await
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID

private val storage = Mutex()
private val downloads = Mutex()

private suspend fun <T> subscription(block: suspend () -> T): T = profileIo {
    downloads.withLock { block() }
}

class ProfileStore(context: Context) {
    private val app = context.applicationContext
    private val root get() = app.noBackupFilesDir.also { it.checkDirectory() }

    suspend fun list(): List<Profile> = profileIo {
        storage.withLock {
            val directory = root
            val names = directory.list() ?: throw ProfileError(NativeErrorCode.IO)
            names.forEach { File(directory, it).discardPending() }
            profileNames(names).map { entry(it).profile() }.sortedByDescending { it.updatedAt }
        }
    }

    suspend fun createLocal(name: String, text: String): Profile = profileIo {
        createLocalProfile(name) { profileBytes(text) }
    }

    suspend fun importFile(uri: Uri): Profile = profileIo {
        checkProfile(uri.scheme == ContentResolver.SCHEME_CONTENT && !uri.authority.isNullOrBlank())
        val resolver = app.contentResolver
        val column = OpenableColumns.DISPLAY_NAME
        val display = resolver.query(uri, arrayOf(column), null, null, null)?.use { cursor ->
            val index = cursor.getColumnIndex(column)
            if (index >= 0 && cursor.moveToFirst()) cursor.getString(index) else null
        } ?: uri.lastPathSegment ?: throw ProfileError(NativeErrorCode.INVALID_ARGUMENT)
        createLocalProfile(display) {
            resolver.openInputStream(uri)?.use { it.boundedBytes() } ?: throw ProfileError(NativeErrorCode.IO)
        }
    }

    private suspend fun createLocalProfile(display: String, readBytes: () -> ByteArray): Profile {
        val name = profileName(display)
        val extension = localProfileExtension(name)
        val bytes = readBytes()
        return storage.withLock { create(ProfileMetadata(name), extension, bytes) }
    }

    suspend fun subscribe(name: String, url: String): Profile = subscription {
        val metadata = ProfileMetadata(profileName(name), url)
        val uri = subscriptionUri(url)
        val bytes = downloadSubscription(uri)
        storage.withLock { create(metadata, profileExtension(uri.rawPath), bytes) }
    }

    suspend fun refresh(file: String): Profile = subscription {
        val before = storage.withLock { entry(file) }
        val url = before.metadata.url ?: throw ProfileError(NativeErrorCode.INVALID_ARGUMENT)
        // Pin this revision so a concurrent edit cannot recycle its inode while we download.
        before.target.withPrivateFile { _, original ->
            val bytes = downloadSubscription(subscriptionUri(url))
            storage.withLock {
                checkProfile(original.st_ino == before.target.privateStat().st_ino, NativeErrorCode.IO)
                update(before, bytes, refreshing = true)
            }
        }
    }

    suspend fun read(file: String): String = profileIo {
        storage.withLock { entry(file).target.readPrivate(PROFILE_LIMIT).decodeToString(throwOnInvalidSequence = true) }
    }

    suspend fun save(file: String, text: String): Profile = profileIo {
        storage.withLock { update(entry(file), profileBytes(text)) }
    }

    suspend fun remove(file: String): Unit = profileIo {
        storage.withLock {
            val current = entry(file)
            checkProfile(file != XudaoVpnControl.activeProfile, NativeErrorCode.ALREADY_RUNNING)
            Os.remove(current.target.path)
            try {
                record(file).delete()
            } catch (_: Exception) {
                // The profile is gone even if the metadata directory is inaccessible.
            }
        }
    }

    private class Entry(val target: File, val metadata: ProfileMetadata) {
        fun profile() = Profile(target.name, metadata.name, metadata.url != null, target.lastModified())
    }

    private fun record(file: String, create: Boolean = false): File {
        val directory = File(root, "profile-metadata")
        if (create && directory.statIfPresent() == null) Os.mkdir(directory.path, OsConstants.S_IRWXU)
        directory.checkDirectory()
        return File(directory, file + ".bin")
    }

    private fun entry(file: String): Entry {
        checkProfile(profileFiles.matches(file))
        val target = File(root, file)
        // An outstanding backup means publication did not finish before process death.
        target.restoreBackup()
        target.privateStat()
        return Entry(target, ProfileMetadata.load(file) { record(file).readPrivate(16 * 1024) })
    }

    private suspend fun create(metadata: ProfileMetadata, extension: String?, bytes: ByteArray): Profile {
        // Direct subscription URLs need not have a suffix. Only retry a parse
        // rejection, never an unsupported feature or an I/O failure.
        val requireRouting = metadata.url != null
        val candidate = try {
            stage(extension ?: "yaml", bytes, requireRouting)
        } catch (error: ProfileError) {
            if (extension != null || error.code != NativeErrorCode.CONFIG) throw error
            stage("toml", bytes, requireRouting)
        }
        try {
            val file = "profile-" + UUID.randomUUID().toString().replace("-", "") + "." + candidate.extension
            val target = File(root, file)
            checkProfile(target.statIfPresent() == null && target.profileBackup.statIfPresent() == null, NativeErrorCode.IO)
            val record = record(file, create = true)
            record.writeNew(metadata.encrypt(file))
            try {
                candidate.renameOver(target)
            } catch (error: Exception) {
                record.delete()
                throw error
            }
            return Entry(target, metadata).profile()
        } finally {
            candidate.delete()
        }
    }

    private suspend fun stage(extension: String, bytes: ByteArray, requireRouting: Boolean): File {
        val candidate = root.pendingFile(extension)
        candidate.writeNew(bytes)
        try {
            val code = XudaoVpnControl.validate(app, candidate.name, requireRouting = requireRouting).await()
            checkProfile(code == NativeErrorCode.OK, code)
            currentCoroutineContext().ensureActive()
            return candidate
        } catch (failure: Throwable) {
            candidate.delete()
            throw failure
        }
    }

    private suspend fun update(current: Entry, bytes: ByteArray, refreshing: Boolean = false): Profile {
        val target = current.target
        val candidate = stage(target.extension, bytes, requireRouting = current.metadata.url != null)
        try {
            // Once the live pathname changes, finish the reload or restore the
            // previous inode even if the calling screen has been dismissed.
            withContext(NonCancellable) {
                val previous = if (refreshing) target.readPrivate(PROFILE_LIMIT) else null
                if (previous != null && target.touchIfUnchanged(previous, bytes)) return@withContext
                val backup = if (target.name == XudaoVpnControl.activeProfile) {
                    target.prepareBackup(previous ?: target.readPrivate(PROFILE_LIMIT))
                } else null
                publishUpdate(target, candidate, backup) { XudaoVpnControl.reload(it).await() }
            }
            return current.profile()
        } finally {
            candidate.delete()
        }
    }
}

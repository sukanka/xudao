package io.xudao.android.app

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import android.system.Os
import android.system.OsConstants
import io.xudao.android.vpn.NativeErrorCode
import io.xudao.android.vpn.XudaoVpnControl
import kotlinx.coroutines.Dispatchers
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
private val activeStaging = mutableSetOf<String>() // Guarded by storage across all ProfileStore instances.

private suspend fun <T> subscriptionResponse(block: suspend () -> T): T = try {
    block()
} catch (error: ProfileError) {
    if (error.code == NativeErrorCode.CONFIG) throw ProfileError(104)
    throw error
}

class ProfileStore(context: Context) {
    private val app = context.applicationContext
    private val root get() = app.noBackupFilesDir.also { it.checkDirectory() }

    suspend fun list(): List<Profile> = profileIo {
        storage.withLock {
            val directory = root
            val names = directory.list() ?: throw ProfileError(NativeErrorCode.IO)
            val profiles = mutableListOf<Profile>()
            for (name in names) {
                val item = File(directory, name)
                when {
                    stagingDirectories.matches(name) && name !in activeStaging -> item.removeStaging()
                    bundleDirectories.matches(name) -> item.bundleProfile()?.let(profiles::add)
                    else -> item.discardPending()
                }
            }
            profileNames(names).mapTo(profiles) { entry(it).profile() }
            profiles.sortedByDescending { it.updatedAt }
        }
    }

    suspend fun createLocal(
        name: String,
        text: String,
        approve: suspend (ImportSummary) -> Boolean = { false },
    ): Profile = profileIo {
        createLocalProfile(name, approve) { profileBytes(text) }
    }

    suspend fun importFile(
        uri: Uri,
        approve: suspend (ImportSummary) -> Boolean = { false },
    ): Profile = profileIo {
        checkProfile(uri.scheme == ContentResolver.SCHEME_CONTENT && !uri.authority.isNullOrBlank())
        val resolver = app.contentResolver
        val column = OpenableColumns.DISPLAY_NAME
        val display = resolver.query(uri, arrayOf(column), null, null, null)?.use { cursor ->
            val index = cursor.getColumnIndex(column)
            if (index >= 0 && cursor.moveToFirst()) cursor.getString(index) else null
        } ?: uri.lastPathSegment ?: throw ProfileError(NativeErrorCode.INVALID_ARGUMENT)
        createLocalProfile(display, approve) {
            resolver.openInputStream(uri)?.use { it.boundedBytes() } ?: throw ProfileError(NativeErrorCode.IO)
        }
    }

    private suspend fun createLocalProfile(
        display: String,
        approve: suspend (ImportSummary) -> Boolean,
        readBytes: () -> ByteArray,
    ): Profile {
        val metadata = ProfileMetadata(profileName(display))
        val extension = localProfileExtension(metadata.name)
        val bytes = readBytes()
        return storage.withLock { create(metadata, extension, bytes) }
            ?: snapshot(metadata, bytes, approve)
    }

    suspend fun subscribe(
        name: String,
        url: String,
        approve: suspend (ImportSummary) -> Boolean = { false },
        approveGlobal: suspend () -> Boolean = { false },
    ): Profile = profileIo {
        val metadata = ProfileMetadata(profileName(name), url)
        val uri = subscriptionUri(url)
        val bytes = subscriptionResponse { downloads.withLock { downloadSubscription(uri) } }
        subscriptionResponse {
            installSubscription(approveGlobal) { globalApproved ->
                storage.withLock { create(metadata, profileExtension(uri.rawPath), bytes, globalApproved) }
            }
        } ?: snapshot(metadata, bytes, approve)
    }

    suspend fun refresh(file: String): Profile = profileIo {
        downloads.withLock {
            val before = storage.withLock { entry(file) }
            val url = before.metadata.url ?: throw ProfileError(NativeErrorCode.INVALID_ARGUMENT)
            // Pin this revision so a concurrent edit cannot recycle its inode while we download.
            before.target.withPrivateFile { _, original ->
                val bytes = subscriptionResponse { downloadSubscription(subscriptionUri(url)) }
                storage.withLock {
                    checkProfile(original.st_ino == before.target.privateStat().st_ino, NativeErrorCode.IO)
                    val current = entry(file)
                    checkProfile(current.metadata.url == url, NativeErrorCode.IO)
                    update(current, bytes, refreshing = true)
                }
            }
        }
    }

    /** Return true only for a validated subscription with authenticated Global consent. */
    suspend fun validateForActivation(file: String): Boolean = profileIo {
        storage.withLock {
            if (!bundleFiles.matches(file)) {
                val metadata = entry(file).metadata
                checkProfile(metadata.available, NativeErrorCode.IO)
                if (metadata.url != null) return@withLock metadata.useGlobal(subscriptionStatus(file))
            }
            val code = XudaoVpnControl.validate(app, file).await()
            checkProfile(code == NativeErrorCode.OK, code)
            false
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
            checkProfile(file != XudaoVpnControl.activeProfile, NativeErrorCode.ALREADY_RUNNING)
            if (bundleFiles.matches(file)) {
                val directory = root
                val bundle = File(directory, file.substringBefore('/'))
                val staging = File(directory, bundle.name.replaceFirst("bundle-", "staging-"))
                checkProfile(bundle.isBundleDirectory() && staging.statIfPresent() == null, NativeErrorCode.IO)
                bundle.renameOver(staging)
                checkProfile(staging.removeStaging(), NativeErrorCode.IO)
                return@withLock
            }
            val current = entry(file)
            Os.remove(current.target.path)
            try {
                record(file).delete()
            } catch (_: Exception) {
                // The profile is gone even if the metadata directory is inaccessible.
            }
        }
    }

    private class Entry(val target: File, val metadata: ProfileMetadata) {
        fun profile() = Profile(target.name, metadata.name, metadata.url != null, target.lastModified(), metadata.available)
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
        // The profile backup is the commit marker for both files after process death.
        val interrupted = target.profileBackup.statIfPresent() != null
        val metadata = ProfileMetadata.load(file) {
            val record = record(file)
            if (interrupted) {
                record.restoreBackup()
            } else if (record.profileBackup.statIfPresent() != null) {
                checkProfile(record.profileBackup.delete(), NativeErrorCode.IO)
            }
            record.readPrivate(16 * 1024)
        }
        if (interrupted) target.restoreBackup()
        target.privateStat()
        return Entry(target, metadata)
    }

    // Only an unsupported original YAML candidate may request an offline import.
    private suspend fun create(
        metadata: ProfileMetadata,
        extension: String?,
        bytes: ByteArray,
        globalApproved: Boolean = false,
    ): Profile? {
        val requireRouting = metadata.url != null
        val staged = try {
            stage(extension ?: "yaml", bytes, requireRouting)
        } catch (error: ProfileError) {
            if (extension != "toml" && error.code == NativeErrorCode.UNSUPPORTED) return null
            if (extension != null || error.code != NativeErrorCode.CONFIG) throw error
            stage("toml", bytes, requireRouting)
        }
        val candidate = staged.file
        try {
            val installed = metadata.forInstall(staged.nodesOnly, globalApproved)
            val file = "profile-" + UUID.randomUUID().toString().replace("-", "") + "." + candidate.extension
            val target = File(root, file)
            checkProfile(target.statIfPresent() == null && target.profileBackup.statIfPresent() == null, NativeErrorCode.IO)
            val record = record(file, create = true)
            record.writeNew(installed.encrypt(file))
            try {
                candidate.renameOver(target)
            } catch (error: Exception) {
                record.delete()
                throw error
            }
            return Entry(target, installed).profile()
        } finally {
            candidate.delete()
        }
    }

    private suspend fun snapshot(
        metadata: ProfileMetadata,
        bytes: ByteArray,
        approve: suspend (ImportSummary) -> Boolean,
    ): Profile {
        val bundle = ProfileBundle.plan(bytes, metadata.url)
        checkProfile(withContext(Dispatchers.Main) { approve(bundle.summary) }, 101)

        val id = UUID.randomUUID().toString().replace("-", "")
        val directory = root
        val staging = File(directory, "staging-$id")
        val target = File(directory, "bundle-$id")
        val file = "${target.name}/profile.yaml"
        storage.withLock {
            Os.mkdir(staging.path, OsConstants.S_IRWXU)
            activeStaging.add(staging.name)
        }
        try {
            downloads.withLock { bundle.stage(app, staging, file, metadata.name) }
            return storage.withLock {
                currentCoroutineContext().ensureActive()
                checkProfile(target.statIfPresent() == null, NativeErrorCode.IO)
                val profile = Profile(file, metadata.name, false, File(staging, "profile.yaml").lastModified())
                staging.renameOver(target)
                activeStaging.remove(staging.name)
                profile
            }
        } catch (failure: Throwable) {
            withContext(NonCancellable) {
                storage.withLock {
                    activeStaging.remove(staging.name)
                    staging.removeStaging()
                }
            }
            throw failure
        }
    }

    private class Staged(val file: File, val nodesOnly: Boolean)

    private suspend fun subscriptionStatus(file: String): Int = XudaoVpnControl.subscriptionStatus(app, file).await()

    private suspend fun stage(extension: String, bytes: ByteArray, requireRouting: Boolean): Staged {
        val candidate = root.pendingFile(extension)
        candidate.writeNew(bytes)
        try {
            val code = if (requireRouting) {
                subscriptionStatus(candidate.name)
            } else {
                XudaoVpnControl.validate(app, candidate.name).await()
            }
            val nodesOnly = requireRouting && code == NativeErrorCode.SUBSCRIPTION_RULES
            checkProfile(code == NativeErrorCode.OK || nodesOnly, code)
            currentCoroutineContext().ensureActive()
            return Staged(candidate, nodesOnly)
        } catch (failure: Throwable) {
            candidate.delete()
            throw failure
        }
    }

    private suspend fun update(current: Entry, bytes: ByteArray, refreshing: Boolean = false): Profile {
        val target = current.target
        val metadata = current.metadata
        checkProfile(metadata.available, NativeErrorCode.IO)
        val staged = if (refreshing) {
            subscriptionResponse { stage(target.extension, bytes, requireRouting = true) }
        } else {
            stage(target.extension, bytes, requireRouting = current.metadata.url != null)
        }
        val candidate = staged.file
        try {
            if (staged.nodesOnly) {
                checkProfile(metadata.globalNodes, NativeErrorCode.SUBSCRIPTION_RULES)
                checkProfile(metadata.useGlobal(subscriptionStatus(target.name)), NativeErrorCode.SUBSCRIPTION_RULES)
            }
            val revoke = if (metadata.globalNodes && !staged.nodesOnly) {
                val cleared = ProfileMetadata(metadata.name, metadata.url).encrypt(target.name)
                ConsentRevocation(record(target.name)) { it.writeNew(cleared) }
            } else null
            // Once the live pathname changes, finish the reload or restore the
            // previous inode even if the calling screen has been dismissed.
            withContext(NonCancellable) {
                val previous = if (refreshing) target.readPrivate(PROFILE_LIMIT) else null
                if (revoke == null && previous != null && target.touchIfUnchanged(previous, bytes)) return@withContext
                val active = target.name == XudaoVpnControl.activeProfile
                val backup = if (active || revoke != null) {
                    target.prepareBackup(previous ?: target.readPrivate(PROFILE_LIMIT))
                } else null
                publishUpdate(target, candidate, backup, revoke) { file, restoring ->
                    val globalNodes = if (restoring) metadata.globalNodes else staged.nodesOnly
                    if (active) XudaoVpnControl.reload(file, globalNodes).await() else NativeErrorCode.OK
                }
            }
            return current.profile()
        } finally {
            candidate.delete()
        }
    }
}

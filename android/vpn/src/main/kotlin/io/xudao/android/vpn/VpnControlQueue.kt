package io.xudao.android.vpn

import io.xudao.android.NativeBridge
import java.io.File
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CompletableFuture
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** Blocking probes and private profile reads must never queue ahead of stop or revoke. */
internal class VpnControlQueue(
    private val currentGeneration: () -> Long?,
    private val send: (Long, String) -> String = NativeBridge::control,
) {
    private val executor = ThreadPoolExecutor(
        2, 2, 30, TimeUnit.SECONDS, ArrayBlockingQueue(8),
        { task -> Thread(task, "xudao-vpn-control").apply { isDaemon = true } },
    ).apply { allowCoreThreadTimeOut(true) }

    fun validate(
        profileName: String,
        requireRouting: Boolean = false,
        privateDirectory: () -> File,
    ): CompletableFuture<Int> {
        if (!VpnProfiles.canValidate(profileName)) return CompletableFuture.completedFuture(NativeErrorCode.INVALID_ARGUMENT)
        return submit(NativeErrorCode.IO) { VpnProfiles.validate(profileName, privateDirectory, requireRouting).code }
    }

    fun subscriptionStatus(profileName: String, privateDirectory: () -> File): CompletableFuture<Int> {
        if (!VpnProfiles.valid(profileName) || '/' in profileName) {
            return CompletableFuture.completedFuture(NativeErrorCode.INVALID_ARGUMENT)
        }
        return submit(NativeErrorCode.IO) { VpnProfiles.subscriptionStatus(profileName, privateDirectory) }
    }

    fun planImport(yaml: String): CompletableFuture<String> {
        // Bound queued UTF-16 strings here. JNI checks strict UTF-8 size on the worker.
        if (yaml.length !in 1..MAX_IMPORT_CHARS) return CompletableFuture.completedFuture("{\"code\":1}")
        return submit("{\"code\":11}") { NativeBridge.importPlan(yaml) }
    }

    fun control(request: String): CompletableFuture<String> {
        val id = currentGeneration() ?: return CompletableFuture.completedFuture(STOPPED)
        if (request.length > MAX_REQUEST_CHARS) return CompletableFuture.completedFuture("{\"code\":1}")
        return submit("{\"code\":11}") {
            // Never retarget queued work, or deliver a late probe to a new session.
            if (currentGeneration() != id) return@submit STOPPED
            val response = send(id, request)
            if (currentGeneration() == id) response else STOPPED
        }
    }

    private fun <T> submit(refused: T, task: () -> T): CompletableFuture<T> = try {
        CompletableFuture.supplyAsync(task, executor)
    } catch (_: RejectedExecutionException) {
        CompletableFuture.completedFuture(refused)
    }

    private companion object {
        const val STOPPED = "{\"code\":4}"
        const val MAX_REQUEST_CHARS = 64 * 1024
        const val MAX_IMPORT_CHARS = 4 * 1024 * 1024
    }
}

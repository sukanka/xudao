package io.xudao.vpntest

import android.app.Activity
import android.app.Instrumentation
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants.AF_INET
import android.system.OsConstants.SOCK_DGRAM
import android.system.OsConstants.S_IRUSR
import android.system.OsConstants.S_IWUSR
import io.xudao.android.NativeBridge
import io.xudao.android.vpn.*
import java.io.File
import java.net.Socket
import java.util.concurrent.TimeUnit
import org.json.JSONObject

/** Explicit opt-in on a prepared device. The allowlist confines capture to the named test client. */
class ServiceForwardingTest : Instrumentation() {
    private var client: String? = null

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        client = arguments?.getString("xudaoTestClient")
        start()
    }

    override fun onStart() {
        val app = targetContext.applicationContext
        val pkg = client
        val result = Bundle()
        if (pkg.isNullOrEmpty()) {
            result.putString("stream", "Skipped (supply xudaoTestClient to run).")
            finish(Activity.RESULT_OK, result)
            return
        }
        val files = mutableListOf<File>()
        var submitted = false
        var cleaned = true
        fun profile(text: String): String {
            val file = File.createTempFile("forwarder-", ".yaml", app.noBackupFilesDir)
            files += file
            Os.chmod(file.path, S_IRUSR or S_IWUSR)
            file.writeText(text)
            return file.name
        }
        val passed = try {
            check(VpnPermission.isGranted(app) && XudaoVpnControl.status.state == VpnLifecycleState.STOPPED)
            val route = PerAppRequest(PerAppMode.ALLOW, allowPackages = listOf(pkg))
            val bad = profile("dns: [")
            val config = "dns: {enable: false}\nrules: ['MATCH,DIRECT']\n"
            val good = profile(config)
            val replacement = profile(config)
            val noRouting = profile("dns: {enable: false}\n")
            val withDns = profile("dns: {enable: true, nameserver: ['1.1.1.1']}\nrules: ['MATCH,DIRECT']\n")
            check(XudaoVpnControl.validate(app, bad).get(8, TimeUnit.SECONDS) == NativeErrorCode.CONFIG)
            check(XudaoVpnControl.validate(app, noRouting).get(8, TimeUnit.SECONDS) == NativeErrorCode.OK)
            check(XudaoVpnControl.validate(app, noRouting, requireRouting = true).get(8, TimeUnit.SECONDS) == NativeErrorCode.CONFIG)
            check(XudaoVpnControl.validate(app, good, requireRouting = true).get(8, TimeUnit.SECONDS) == NativeErrorCode.OK)
            val engine = NativeVpnEngine { app.noBackupFilesDir }
            engine.profileName = withDns
            check(engine.readiness() == EngineReadiness.Ready && engine.dnsEnabled)
            engine.profileName = good
            check(engine.readiness() == EngineReadiness.Ready && !engine.dnsEnabled)
            check(XudaoVpnControl.status.state == VpnLifecycleState.STOPPED)
            check(XudaoVpnControl.startIfGranted(app, bad, route) == XudaoVpnStartResult.Started)
            submitted = true
            await { XudaoVpnControl.status.error?.code == "E_CONFIG" }
            Socket().use { tcp ->
                await { XudaoVpnControl.protectSocket(tcp) }
                check(!tcp.isBound && !tcp.isConnected && !tcp.isClosed)
            }
            check(XudaoVpnControl.startIfGranted(app, good, route) == XudaoVpnStartResult.Started)
            await { XudaoVpnControl.status.state == VpnLifecycleState.RUNNING }
            val started = XudaoVpnControl.startedAtMillis
            check(started in 1..SystemClock.elapsedRealtime() && XudaoVpnControl.activeProfile == good)
            Socket().use { tcp ->
                check(XudaoVpnControl.protectSocket(tcp))
                check(!tcp.isBound && !tcp.isConnected && !tcp.isClosed)
            }
            val socket = Os.socket(AF_INET, SOCK_DGRAM, 0)
            try {
                ParcelFileDescriptor.dup(socket).use { check(NativeBridge.protectFd(it.fd)) }
            } finally {
                Os.close(socket)
            }
            val stats = JSONObject(XudaoVpnControl.stats().get(8, TimeUnit.SECONDS))
            check(stats.getInt("code") == 0 && stats.has("tcp") && stats.has("udp"))
            check(XudaoVpnControl.reload(bad).get(8, TimeUnit.SECONDS) == NativeErrorCode.CONFIG)
            check(XudaoVpnControl.activeProfile == good)
            check(XudaoVpnControl.reload(replacement).get(8, TimeUnit.SECONDS) == NativeErrorCode.OK)
            check(XudaoVpnControl.activeProfile == replacement && XudaoVpnControl.startedAtMillis == started)
            check(XudaoVpnControl.stop(app).get(8, TimeUnit.SECONDS) == NativeErrorCode.OK)
            check(XudaoVpnControl.stop(app).get(8, TimeUnit.SECONDS) == NativeErrorCode.OK)
            await { XudaoVpnControl.status.state == VpnLifecycleState.STOPPED }
            check(XudaoVpnControl.activeProfile == null && XudaoVpnControl.startedAtMillis == 0L)
            check(JSONObject(XudaoVpnControl.stats().get(8, TimeUnit.SECONDS)).getInt("code") == NativeErrorCode.NOT_RUNNING)
            result.putString("stream", "Service startup failure, forwarding startup, stats, reload and stop passed.")
            true
        } catch (_: Exception) {
            result.putString("stream", "Service lifecycle check failed. State: " + XudaoVpnControl.status)
            false
        } finally {
            if (submitted) cleaned = try {
                XudaoVpnControl.stop(app).get(8, TimeUnit.SECONDS) == NativeErrorCode.OK
            } catch (_: Exception) { false }
            files.forEach { it.delete() }
        }
        if (!cleaned) result.putString("stream", "Service cleanup failed.")
        finish(if (passed && cleaned) Activity.RESULT_OK else Activity.RESULT_CANCELED, result)
    }

    private fun await(condition: () -> Boolean) {
        val deadline = SystemClock.elapsedRealtime() + 20000
        while (!condition()) {
            check(SystemClock.elapsedRealtime() < deadline)
            SystemClock.sleep(25)
        }
    }
}

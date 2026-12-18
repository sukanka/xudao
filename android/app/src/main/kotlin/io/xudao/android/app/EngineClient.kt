package io.xudao.android.app

import io.xudao.android.vpn.NativeErrorCode
import io.xudao.android.vpn.XudaoVpnControl
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.future.await
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject

internal class EngineError(val code: Int) : Exception()

internal fun checkCode(code: Int) {
    if (code != NativeErrorCode.OK) throw EngineError(code)
}

internal data class Page<T>(val items: List<T>, val truncated: Boolean)

private inline fun <T> JSONArray.objects(read: (JSONObject) -> T) = List(length()) { read(getJSONObject(it)) }

internal class EngineClient(
    private val send: suspend (String) -> String = { XudaoVpnControl.control(it).await() },
) {
    private suspend fun <T> call(op: String, vararg args: Pair<String, Any>, read: (JSONObject) -> T): T =
        withContext(Dispatchers.Default) {
            val request = JSONObject().put("op", op)
            for ((key, value) in args) request.put(key, value)
            val response = withTimeoutOrNull(10_000) { send(request.toString()) }
                ?: throw EngineError(NativeErrorCode.IO)
            val json = JSONObject(response)
            checkCode(json.opt("code") as? Int ?: NativeErrorCode.INTERNAL)
            read(json)
        }

    suspend fun dashboard() = call("dashboard") {
        Dashboard(
            Mode.valueOf(it.getString("mode").uppercase()), it.getLong("upload"),
            it.getLong("download"), it.getInt("count"),
        )
    }

    suspend fun groups() = call("groups") { json ->
        val groups = json.getJSONArray("groups").objects { group ->
            ProxyGroup(
                group.getString("name"), group.getString("kind"), group.getString("now"),
                if (group.isNull("fixed")) null else group.getString("fixed"),
                group.getJSONArray("members").objects { member ->
                    ProxyMember(member.getString("name"), if (member.isNull("delay")) null else member.getInt("delay"))
                },
            )
        }
        Page(groups, json.getBoolean("truncated"))
    }

    suspend fun connections() = call("connections") { json ->
        val connections = json.getJSONArray("connections").objects { item ->
            val chain = item.getJSONArray("chain")
            Connection(
                item.getLong("id"), item.getString("network"), item.getString("target"), item.getString("rule"),
                List(chain.length(), chain::getString), item.getLong("upload"), item.getLong("download"),
            )
        }
        Page(connections, json.getBoolean("truncated"))
    }

    suspend fun select(group: String, name: String) = call("select", "group" to group, "name" to name) {}
    suspend fun reset(group: String) = call("reset", "group" to group) {}
    suspend fun setMode(mode: Mode) = call("mode", "mode" to mode.name.lowercase()) {}
    suspend fun probe(name: String) = call("probe", "name" to name) { it.getInt("delay") }
    suspend fun close(id: Long) = call("close", "id" to id) {}
    suspend fun closeAll() = call("closeAll") {}
}

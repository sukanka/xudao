package io.xudao.android.app

import io.xudao.android.vpn.NativeErrorCode
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class EngineClientTest {
    @Test
    fun readsActualTotalsSelectionsAndLeafFirstChains() = runBlocking {
        val caller = Thread.currentThread()
        val engine = EngineClient { request ->
            assertTrue(caller !== Thread.currentThread())
            val response = JSONObject().put("code", 0).put("truncated", true)
            when (JSONObject(request).getString("op")) {
                "dashboard" -> response.put("mode", "global").put("count", 7)
                    .put("upload", 9_000_000_000L).put("download", 2L)
                "groups" -> {
                    val members = JSONArray().put(JSONObject().put("name", "a").put("delay", JSONObject.NULL))
                        .put(JSONObject().put("name", "b").put("delay", 42))
                    val group = JSONObject().put("name", "Auto").put("now", "b").put("fixed", "a")
                        .put("kind", "url-test").put("members", members)
                    response.put("groups", JSONArray().put(group).put(JSONObject(group.toString()).put("fixed", JSONObject.NULL)))
                }
                "connections" -> {
                    val item = JSONObject().put("id", Long.MAX_VALUE).put("network", "tcp").put("rule", "match")
                        .put("target", "example.org:443").put("chain", JSONArray().put("b").put("Auto"))
                        .put("upload", 10L).put("download", 8_000_000_000L)
                    response.put("connections", JSONArray().put(item))
                }
                else -> error("Unexpected request")
            }
            response.toString()
        }
        assertEquals(Dashboard(Mode.GLOBAL, 9_000_000_000L, 2, 7), engine.dashboard())
        val groups = engine.groups()
        assertTrue(groups.truncated)
        assertEquals(ProxyGroup("Auto", "url-test", "b", "a", listOf(ProxyMember("a", null), ProxyMember("b", 42))),
            groups.items.first())
        assertNull(groups.items.last().fixed)
        val connections = engine.connections()
        assertTrue(connections.truncated)
        assertEquals(Connection(Long.MAX_VALUE, "tcp", "example.org:443", "match", listOf("b", "Auto"), 10, 8_000_000_000L),
            connections.items.single())
    }

    @Test
    fun commandsUseExactKeysEscapedNamesAndLongIds() = runBlocking {
        val requests = mutableListOf<Map<String, Any>>()
        val engine = EngineClient {
            val request = JSONObject(it)
            requests += request.keys().asSequence().associateWith(request::get)
            JSONObject().put("code", 0).put("delay", 35).toString()
        }
        val name = "a\"b\\c"
        engine.select("Auto", name)
        engine.reset("Auto")
        engine.setMode(Mode.RULE)
        assertEquals(35, engine.probe(name))
        engine.close(Long.MAX_VALUE)
        engine.closeAll()
        assertEquals(listOf(
            mapOf("op" to "select", "group" to "Auto", "name" to name),
            mapOf("op" to "reset", "group" to "Auto"),
            mapOf("op" to "mode", "mode" to "rule"),
            mapOf("op" to "probe", "name" to name),
            mapOf("op" to "close", "id" to Long.MAX_VALUE),
            mapOf("op" to "closeAll"),
        ), requests)
    }

    @Test
    fun missingOrCoercedCodesCannotAcknowledgeACommand() {
        for (code in listOf(null, "0", 0.5)) {
            val engine = EngineClient { JSONObject().put("code", code).toString() }
            val failure = assertThrows(EngineError::class.java) { runBlocking { engine.closeAll() } }
            assertEquals(NativeErrorCode.INTERNAL, failure.code)
        }
    }

    @Test
    fun nonzeroCodePrecedesPayloadParsingAndDiscardsUntrustedText() {
        val engine = EngineClient {
            JSONObject().put("code", NativeErrorCode.CONFIG).put("message", "private").toString()
        }
        val failure = assertThrows(EngineError::class.java) { runBlocking { engine.dashboard() } }
        assertEquals(NativeErrorCode.CONFIG, failure.code)
        assertNull(failure.message)
        assertFalse(failure.toString().contains("private"))
    }
}

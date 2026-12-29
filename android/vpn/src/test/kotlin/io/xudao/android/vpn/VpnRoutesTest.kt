package io.xudao.android.vpn

import java.net.InetAddress
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnRoutesTest {
    private fun route(ip: String, prefix: Int) = VpnRoute(InetAddress.getByName(ip), prefix)

    @Test
    fun exclusionsMustLeaveTheEntireFakeIpNetworkInTheTunnel() {
        val pool = route("198.18.0.0", 15)
        fun plan(vararg holes: VpnRoute) = VpnRoutes.Plan(holes.toSet(), emptyList())
        assertTrue(plan().captures(pool))
        assertFalse(plan(pool).captures(pool))
        assertFalse(plan(route("198.19.255.254", 32)).captures(pool))
        assertTrue(plan(route("198.20.0.0", 16), route("c612::", 16)).captures(pool))
        val lan = plan(route("192.168.0.0", 16))
        assertTrue(lan.captures(pool))
        assertFalse(lan.captures(route("192.168.50.0", 24)))
    }
}

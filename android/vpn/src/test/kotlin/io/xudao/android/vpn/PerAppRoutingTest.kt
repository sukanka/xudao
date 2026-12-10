package io.xudao.android.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PerAppRoutingTest {

    private val ownPackage = "io.xudao.android"
    private val installed = setOf(
        ownPackage,
        "com.example.alpha",
        "com.example.beta",
    )
    private val packageProbe: (String) -> Boolean = { it in installed }

    private fun resolve(
        mode: PerAppMode,
        allow: List<String> = emptyList(),
        deny: List<String> = emptyList(),
    ): PerAppDecision = PerAppRouting.resolve(
        PerAppRequest(mode, allow, deny),
        ownPackage,
        packageProbe,
    )

    private fun rejection(decision: PerAppDecision): VpnError {
        assertTrue(decision is PerAppDecision.Rejected)
        return (decision as PerAppDecision.Rejected).error
    }

    @Test
    fun allModeRoutesEveryAppExceptXudao() {
        val decision = resolve(PerAppMode.ALL)

        assertTrue(decision is PerAppDecision.Accepted)
        assertEquals(
            PerAppPlan.AllApps(listOf(ownPackage)),
            (decision as PerAppDecision.Accepted).plan,
        )
    }

    @Test
    fun allModeRejectsUnexpectedLists() {
        val decision = resolve(PerAppMode.ALL, deny = listOf("com.example.alpha"))

        assertEquals(PerAppRouting.UNEXPECTED_LIST, rejection(decision).code)
    }

    @Test
    fun emptyAllowListIsRejectedBecauseAndroidTreatsItAsAllApps() {
        val decision = resolve(PerAppMode.ALLOW)

        assertEquals(PerAppRouting.EMPTY_ALLOW, rejection(decision).code)
    }

    @Test
    fun allowListCannotContainTheHostPackage() {
        val decision = resolve(PerAppMode.ALLOW, allow = listOf(ownPackage))

        assertEquals(PerAppRouting.OWN_PACKAGE, rejection(decision).code)
    }

    @Test
    fun allowListRejectsUnknownPackages() {
        val decision = resolve(PerAppMode.ALLOW, allow = listOf("com.example.missing"))

        assertEquals(PerAppRouting.UNKNOWN_PACKAGE, rejection(decision).code)
    }

    @Test
    fun allowAndDenyListsCannotBeCombined() {
        val decision = resolve(
            PerAppMode.DENY,
            allow = listOf("com.example.alpha"),
            deny = listOf("com.example.beta"),
        )

        assertEquals(PerAppRouting.MIXED, rejection(decision).code)
    }

    @Test
    fun denyModeAddsTheHostPackageAndSorts() {
        val decision = resolve(
            PerAppMode.DENY,
            deny = listOf("com.example.beta", "com.example.alpha"),
        )

        assertTrue(decision is PerAppDecision.Accepted)
        assertEquals(
            PerAppPlan.DenyOnly(
                listOf("com.example.alpha", "com.example.beta", ownPackage),
            ),
            (decision as PerAppDecision.Accepted).plan,
        )
    }

    @Test
    fun denyModeRejectsUnknownPackages() {
        val decision = resolve(PerAppMode.DENY, deny = listOf("com.example.missing"))

        assertEquals(PerAppRouting.UNKNOWN_PACKAGE, rejection(decision).code)
    }

    @Test
    fun duplicatePackagesAreDeduplicated() {
        val decision = resolve(
            PerAppMode.ALLOW,
            allow = listOf("com.example.alpha", "com.example.alpha"),
        )

        assertTrue(decision is PerAppDecision.Accepted)
        assertEquals(
            PerAppPlan.AllowOnly(listOf("com.example.alpha")),
            (decision as PerAppDecision.Accepted).plan,
        )
    }

    @Test
    fun malformedPackageNamesAreRejected() {
        val decision = resolve(PerAppMode.ALLOW, allow = listOf("com..example"))

        assertEquals(PerAppRouting.INVALID_PACKAGE, rejection(decision).code)
    }

    @Test
    fun invalidHostPackageIsRejected() {
        val decision = PerAppRouting.resolve(
            PerAppRequest(PerAppMode.ALL),
            "not a package",
            packageProbe,
        )

        assertEquals(PerAppRouting.INVALID_PACKAGE, rejection(decision).code)
    }

    @Test
    fun allowModeKeepsOnlyTheRequestedInstalledPackages() {
        val decision = resolve(
            PerAppMode.ALLOW,
            allow = listOf("com.example.beta", "com.example.alpha"),
        )

        assertTrue(decision is PerAppDecision.Accepted)
        assertEquals(
            PerAppPlan.AllowOnly(listOf("com.example.alpha", "com.example.beta")),
            (decision as PerAppDecision.Accepted).plan,
        )
    }
}

package io.xudao.android.vpn

enum class PerAppMode { ALL, ALLOW, DENY }

/**
 * Validated input for `VpnService.Builder`. Android rejects mixed allow and
 * deny lists, and an empty allow list means "all applications", which is the
 * opposite of an allowlist. Both cases fail closed here.
 */
sealed interface PerAppPlan {
    /** Route every application except the listed packages. */
    data class AllApps(val excludedPackages: List<String>) : PerAppPlan

    /** Route only the listed packages. */
    data class AllowOnly(val packages: List<String>) : PerAppPlan

    /** Route every application except the listed packages. */
    data class DenyOnly(val excludedPackages: List<String>) : PerAppPlan
}

data class PerAppRequest(
    val mode: PerAppMode,
    val allowPackages: List<String> = emptyList(),
    val denyPackages: List<String> = emptyList(),
)

sealed interface PerAppDecision {
    data class Accepted(val plan: PerAppPlan) : PerAppDecision

    data class Rejected(val error: VpnError) : PerAppDecision
}

object PerAppRouting {
    const val MIXED = "E_PER_APP_MIXED"
    const val EMPTY_ALLOW = "E_PER_APP_EMPTY_ALLOW"
    const val OWN_PACKAGE = "E_PER_APP_OWN_PACKAGE"
    const val UNKNOWN_PACKAGE = "E_PER_APP_UNKNOWN_PACKAGE"
    const val INVALID_PACKAGE = "E_PER_APP_INVALID_PACKAGE"
    const val UNEXPECTED_LIST = "E_PER_APP_UNEXPECTED_LIST"

    private val PACKAGE_NAME = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)*")

    private const val ANDROID_FRAMEWORK_PACKAGE = "android"

    /**
     * @param isInstalled package-manager probe; a package that cannot be
     *   resolved is reported, never silently dropped.
     */
    fun resolve(
        request: PerAppRequest,
        ownPackage: String,
        isInstalled: (String) -> Boolean,
    ): PerAppDecision {
        if (!PACKAGE_NAME.matches(ownPackage)) {
            return PerAppDecision.Rejected(
                VpnError(INVALID_PACKAGE, "The host package name is not a valid Android package."),
            )
        }

        val allow = request.allowPackages.map(String::trim).distinct()
        val deny = request.denyPackages.map(String::trim).distinct()

        if (allow.isNotEmpty() && deny.isNotEmpty()) {
            return PerAppDecision.Rejected(
                VpnError(MIXED, "Allow and deny package lists cannot be combined in one interface."),
            )
        }

        return when (request.mode) {
            PerAppMode.ALL -> {
                if (allow.isNotEmpty() || deny.isNotEmpty()) {
                    PerAppDecision.Rejected(
                        VpnError(
                            UNEXPECTED_LIST,
                            "All-applications mode does not accept allow or deny package lists.",
                        ),
                    )
                } else {
                    PerAppDecision.Accepted(PerAppPlan.AllApps(listOf(ownPackage)))
                }
            }

            PerAppMode.ALLOW -> {
                when {
                    allow.isEmpty() -> PerAppDecision.Rejected(
                        VpnError(
                            EMPTY_ALLOW,
                            "An empty allowlist would route every application; refusing it.",
                        ),
                    )

                    ownPackage in allow -> PerAppDecision.Rejected(
                        VpnError(
                            OWN_PACKAGE,
                            "The xudao package cannot be in its own allowlist.",
                        ),
                    )

                    else -> validate(allow, isInstalled)?.let(PerAppDecision::Rejected)
                        ?: PerAppDecision.Accepted(PerAppPlan.AllowOnly(allow.sorted()))
                }
            }

            PerAppMode.DENY -> validate(deny, isInstalled)?.let(PerAppDecision::Rejected)
                ?: PerAppDecision.Accepted(
                    PerAppPlan.DenyOnly((deny + ownPackage).distinct().sorted()),
                )
        }
    }

    private fun validate(
        packages: List<String>,
        isInstalled: (String) -> Boolean,
    ): VpnError? {
        for (packageName in packages) {
            if (!PACKAGE_NAME.matches(packageName)) {
                // Never echo a malformed raw name back to the host.
                return VpnError(INVALID_PACKAGE, "A package in the per-application list is not valid.")
            }
            if (packageName != ANDROID_FRAMEWORK_PACKAGE && !isInstalled(packageName)) {
                return VpnError(
                    UNKNOWN_PACKAGE,
                    "A package in the per-application list is not installed.",
                )
            }
        }
        return null
    }
}

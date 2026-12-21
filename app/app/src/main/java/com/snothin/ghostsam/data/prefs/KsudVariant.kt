package com.snothin.ghostsam.data.prefs

/** KSU kernel-side variant for ksud-delivering routes (DirtyFrag standalone and UAR): the chain
 *  re-delivers ksud every run; an already loaded variant is not replaced - switching needs a
 *  reboot. Effective value resolves at one point (SettingsPrefs.effectiveKsudVariant). */
enum class KsudVariant(
    val wireName: String,
    /** UAR loader variants stay gated until each completes a clean-boot device matrix. */
    val uarUmhVerified: Boolean,
) {
    Default("default", true),
    Next("next", false),
    SukiSU("sukisu", false),
    MapleSU("maplesu", false);

    val label: String
        get() = when (this) {
            Default -> "KernelSU"
            Next -> "KernelSU-Next"
            SukiSU -> "SukiSU-Nova"
            MapleSU -> "MapleSU"
        }

    companion object {
        const val PACKAGE_MAPLESU = "dev.maplesu.manager"
        const val MAPLESU_CERT_SHA256 =
            "cd0c477bcacc58c694367cb9a2f696d3bfd5de3e0ee8a0e25451cecbf312db90"
        const val MAPLESU_CERT_DER_SIZE = 911

        fun parse(raw: String?): KsudVariant =
            entries.firstOrNull { it.name.equals(raw, ignoreCase = true) } ?: Default
    }
}

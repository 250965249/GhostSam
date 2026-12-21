package com.snothin.ghostsam.data.channel

/** How the payload runs on-device: Adb = built-in wireless-debug bridge (default), Shizuku = Shizuku channel;
 *  both act as shell (uid 2000). Persisted under `execution_mode`. */
enum class ExecutionMode {
    Adb,
    Shizuku,
    /** App-hosted UAR runner selected automatically by payload scheme, never persisted as a channel. */
    Local;

    companion object {
        fun parse(raw: String?): ExecutionMode {
            val parsed = entries.firstOrNull { it.name.equals(raw, ignoreCase = true) }
            return if (parsed == null || parsed == Local) Adb else parsed
        }
    }
}

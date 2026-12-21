package com.snothin.ghostsam.data

/** App-side runtime contract (device paths / env names); keep in sync with exploit/src/common/const.h. */
object Contract {

    const val BOOT_LOG = "/data/local/tmp/ghostsam-boot.log"

    const val LEGACY_BOOT_LOG = "/data/local/tmp/ghostlock-boot.log"

    const val RUN_LOG = "/data/local/tmp/ghostsam-run.log"

    const val LEGACY_RUN_LOG = "/data/local/tmp/ghostlock-run.log"

    const val LINES_CONF = "/data/local/tmp/ghostsam-lines.conf"

    const val LEGACY_LINES_CONF = "/data/local/tmp/ghostlock-lines.conf"

    const val CONF = "/data/local/tmp/ghostsam.conf"

    const val LEGACY_CONF = "/data/local/tmp/ghostlock.conf"

    const val PRELOAD = "/data/local/tmp/preload.so"

    const val PRELOAD_S22 = "/data/local/tmp/cve-2026-43499"

    const val ROOT_HELPER = "/data/local/tmp/cve-2026-43499-root"

    const val ROOT_PROOF = "/data/local/tmp/root_proof"

    const val KSUD = "/data/local/tmp/ksud"

    const val KSUD_STAGE = "/data/local/tmp/.ksud-stage"

    const val SOCKET = "/data/local/tmp/temp_su.sock"

    const val DFR_DIR = "/data/local/tmp/dirtyfrag"

    const val DFR_PAYLOAD = "$DFR_DIR/dfr_payload"

    const val DFR_LKM = "$DFR_DIR/dfr_lkm.ko"

    const val DFR_STATUS = "$DFR_DIR/dfr-payload.status"

    const val ENV_NO_KSU = "GHOSTSAM_NO_KSU"

    const val LEGACY_ENV_NO_KSU = "GHOSTLOCK_NO_KSU"

    /** Manager package selected by `KsudVariant`, consumed by the native late-load handoff. */
    const val ENV_KSU_PACKAGE = "GHOSTSAM_KSU_PACKAGE"

    /** Kernel/userspace family consumed by the native late-load handoff. */
    const val ENV_KSU_VARIANT = "GHOSTSAM_KSU_VARIANT"

    /** App-private root proof path for Local UAR; defaults to ROOT_PROOF for Shell backends. */
    const val ENV_ROOT_PROOF = "GHOSTSAM_ROOT_PROOF_PATH"

    /** App-private su_daemon socket path for Local UAR; Shell backends use SOCKET. */
    const val ENV_SU_SOCKET = "GHOSTSAM_SU_SOCK_PATH"

    /** Chain selector read by the native payload; only set for the UAR scheme. */
    const val ENV_CHAIN = "GHOSTSAM_CHAIN"

    const val CHAIN_UAR = "uar"

    /** Paths removed before staging (`rm -f`): stale same-size files bypass the write-size cache;
     *  leftover status/env can be mistaken for this run's result. */
    val STALE_FILES = listOf(
        PRELOAD,
        PRELOAD_S22,
        KSUD,
        KSUD_STAGE,
        ROOT_HELPER,
        ROOT_PROOF,
        LINES_CONF,
        LEGACY_LINES_CONF,
        CONF,
        LEGACY_CONF,
        DFR_PAYLOAD,
        DFR_LKM,
        DFR_STATUS,
        BOOT_LOG,
        LEGACY_BOOT_LOG,
    )
}

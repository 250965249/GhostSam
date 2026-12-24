from __future__ import annotations

import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]


class UarEnvHygieneTests(unittest.TestCase):
    def test_s9380_constructor_strips_ld_preload_before_uar_entry(self):
        source = (REPO / "exploit/src/series/s9380/entry.c").read_text(
            encoding="utf-8"
        )
        constructor = source.split("__attribute__((constructor))", 1)[1]

        self.assertLess(
            constructor.index('unsetenv("LD_PRELOAD")'),
            constructor.index("run_exploit("),
        )

    def test_root_daemon_child_strips_injection_env_before_exec(self):
        source = (REPO / "exploit/src/chains/uar/uar.c").read_text(
            encoding="utf-8"
        )
        child = source.split("if (pid == 0) {", 1)[1].split("execl(", 1)[0]

        self.assertIn('unsetenv("LD_PRELOAD")', child)
        self.assertIn('unsetenv("GHOSTSAM_CHAIN")', child)

    def test_packaged_s9380_payload_contains_ld_preload_cleanup(self):
        payload = (
            REPO / "app/app/src/main/assets/payloads/s9380/preload.so"
        ).read_bytes()

        self.assertIn(b"LD_PRELOAD", payload)
        self.assertIn(b"GHOSTSAM_KSU_VARIANT", payload)
        self.assertIn(b"GHOSTSAM_KSU_PACKAGE", payload)
        self.assertIn(b"GHOSTSAM_ROOT_PROOF_PATH", payload)
        self.assertIn(b"ROOT_CLEANUP_WARN", payload)
        self.assertIn(b"ROOT_MIRROR_WARN", payload)
        self.assertIn(b"/data/adb/ghostsam-boot.log", payload)

    def test_packaged_s9380_daemon_contains_variant_handoff(self):
        daemon = (
            REPO / "app/app/src/main/assets/payloads/s9380/su_daemon"
        ).read_bytes()

        self.assertIn(b"GHOSTSAM_KSU_VARIANT", daemon)
        self.assertIn(b"GHOSTSAM_KSU_PACKAGE", daemon)
        self.assertIn(b"late-load: driver not ready after 15s", daemon)
        self.assertIn(b"late-load: unlink", daemon)

    def test_uar_exposes_next_and_sukisu_but_not_maplesu(self):
        settings = (
            REPO
            / "app/app/src/main/java/com/snothin/ghostsam/data/prefs/SettingsPrefs.kt"
        ).read_text(encoding="utf-8")
        variants = (
            REPO / "app/app/src/main/java/com/snothin/ghostsam/data/prefs/KsudVariant.kt"
        ).read_text(encoding="utf-8")
        pack = (
            REPO
            / "app/app/src/main/java/com/snothin/ghostsam/data/exploit/ExploitPack.kt"
        ).read_text(encoding="utf-8")
        assets = (
            REPO
            / "app/app/src/main/java/com/snothin/ghostsam/data/exploit/KsudAssets.kt"
        ).read_text(encoding="utf-8")

        self.assertIn("PayloadScheme.DfrStandalone -> KsudVariant.entries", settings)
        self.assertIn(
            "PayloadScheme.Uar -> KsudVariant.entries.filter { it.uarUmhAllowed }",
            settings,
        )
        self.assertIn('Default("default", true)', variants)
        self.assertIn('Next("next", true)', variants)
        self.assertIn('SukiSU("sukisu", true)', variants)
        self.assertIn('MapleSU("maplesu", false)', variants)
        screen = (
            REPO
            / "app/app/src/main/java/com/snothin/ghostsam/ui/screen/SettingsScreen.kt"
        ).read_text(encoding="utf-8")
        self.assertIn("SettingsPrefs.allowedKsudVariants(context)", screen)
        self.assertIn("fun supportsKsudVariant(context: Context)", settings)
        self.assertIn(
            "KsudAssets.assetPath(SettingsPrefs.effectiveKsudVariant(context))",
            pack,
        )
        for asset in ("ksud-next", "ksud-sukisu"):
            self.assertIn(asset, assets)

    def test_app_passes_selected_manager_package_to_native(self):
        model = (
            REPO
            / "app/app/src/main/java/com/snothin/ghostsam/data/exploit/ExploitViewModel.kt"
        ).read_text(encoding="utf-8")
        contract = (
            REPO / "app/app/src/main/java/com/snothin/ghostsam/data/Contract.kt"
        ).read_text(encoding="utf-8")

        self.assertIn(
            'const val ENV_KSU_PACKAGE = "GHOSTSAM_KSU_PACKAGE"', contract
        )
        self.assertIn('const val ENV_KSU_VARIANT = "GHOSTSAM_KSU_VARIANT"', contract)
        self.assertIn("Contract.ENV_KSU_VARIANT", model)
        self.assertIn("Contract.ENV_KSU_PACKAGE", model)
        self.assertIn("KernelSuProbe.preferredManagerPackage(context)", model)

    def test_daemon_uses_selected_package_and_content_checked_stage(self):
        ksu = (
            REPO / "exploit/src/common/ksu.h"
        ).read_text(encoding="utf-8")
        daemon = (
            REPO / "exploit/src/common/su_daemon.h"
        ).read_text(encoding="utf-8")
        client = (
            REPO / "exploit/src/common/ksu_client.c"
        ).read_text(encoding="utf-8")

        self.assertIn("ksu_env_variant", ksu)
        self.assertIn("ksu_env_package", ksu)
        self.assertIn("ksu_package_name_valid", ksu)
        self.assertIn("KSU_UAR_ALLOW_NEXT    1", ksu)
        self.assertIn("KSU_UAR_ALLOW_SUKISU  1", ksu)
        self.assertIn("KSU_UAR_ALLOW_MAPLESU 0", ksu)
        self.assertIn("ksu_variant_uar_supported", ksu)
        self.assertIn("KSU_VERSION_PATCHED 32841U", ksu)
        self.assertIn("KSU_VERSION_PATCHED_LATEST 32843U", ksu)
        self.assertIn("KSU_VERSION_DEFAULT_MAX 32999U", ksu)
        self.assertIn("KSU_VERSION_NEXT_MIN 33000U", ksu)
        self.assertIn("KSU_VERSION_SUKISU_MAX 35999U", ksu)
        self.assertIn("KSU_UAPI_MIN 6U", ksu)
        self.assertIn("KSU_UAPI_MAX 7U", ksu)
        self.assertIn("info->uapi_version >= KSU_UAPI_MIN", ksu)
        self.assertIn("ksu_files_equal", ksu)
        self.assertIn('"--package-name", (char *)pkg', daemon)
        self.assertNotIn('"--package-name", "me.weishu.kernelsu"', daemon)
        self.assertIn("ksu_variant_needs_stage", daemon)
        self.assertIn("wait_kernelsu_control", daemon)
        self.assertIn("ksu_files_equal(src, dst)", client)
        verify = daemon.split(
            "static int verify_kernelsu_control", 1
        )[1].split("static int wait_kernelsu_control", 1)[0]
        self.assertIn("if (rc != 0)", verify)

    def test_umh_environment_carries_selected_package(self):
        source = (
            REPO / "exploit/src/chains/uar/uar_umh.c"
        ).read_text(encoding="utf-8")

        self.assertIn("ENV_KSU_VARIANT", source)
        self.assertIn("ENV_KSU_PACKAGE", source)
        self.assertIn("ksu_env_variant(&variant)", source)
        self.assertIn("ksu_env_package(variant, &pkg)", source)
        self.assertIn("FAKE_ENV_VARIANT", source)
        self.assertIn("FAKE_ENV_PACKAGE", source)

    def test_uar_fast_path_uses_ranked_blind_schedule(self):
        source = (
            REPO / "exploit/src/chains/uar/uar_umh.c"
        ).read_text(encoding="utf-8")
        stage_b = (
            REPO / "exploit/src/chains/uar/stageb_umh.inc"
        ).read_text(encoding="utf-8")

        self.assertIn("#define FAST_STAGE_A_PASSES    6U", source)
        self.assertIn("#define FAST_WRITE_PASSES      3U", source)
        self.assertIn("#define MAX_WRITE_TRIALS       64U", source)
        self.assertEqual(source.count("trial < MAX_WRITE_TRIALS"), 2)
        self.assertIn(
            "{ 32768, 24,     0, 1000, 0, 0, 0, 0, 40 }", stage_b
        )
        self.assertEqual(
            stage_b.count("{     1, 50,     0, 2000, 0, 0, 0, 0, 80 }"),
            2,
        )
        self.assertIn(
            "g_prof.fast_stage_a_attempts * FAST_STAGE_A_PASSES", source
        )
        self.assertIn("fast_index < fast_attempts", source)
        self.assertIn("&slide, NULL, &winning_cfg", source)
        self.assertEqual(
            source.count("fast_index < fast_write_total"), 2
        )
        self.assertEqual(source.count("bool blind_fast = g_blind_drain_ready;"), 2)
        self.assertIn("if (!blind_fast && trial == 0U && preferred)", source)
        self.assertIn(
            "if (!blind_fast && trial == 0U && safe_preferred)", source
        )
        self.assertNotIn("fast_trial % 4U", source)
        self.assertNotIn("fixed_attempt", source)
        self.assertIn(
            "{ 32768, 50,     0, 1000, 0, 0, 0, 0, 80 }", stage_b
        )
        self.assertIn(
            "{ 65000, 28,     0, 2000, 0, 0, 0, 0, 40 }", stage_b
        )
        self.assertIn("#define BLIND_TOPOUT_DEFAULT   1024U", stage_b)
        self.assertIn("#define BLIND_SPARES_MAX       131072U", stage_b)
        self.assertIn("#define STAGE_B_RC_NO_TOPOUT   (-2)", stage_b)
        self.assertIn("blind_topup_target", stage_b)
        self.assertIn("stage_b_blind_topup_allows", stage_b)
        self.assertIn("BLIND_TOPOUT_EXHAUSTED", stage_b)
        self.assertIn("if (spare_target > remaining)", stage_b)
        self.assertNotIn("spare_target = remaining;", stage_b)
        self.assertEqual(source.count("if (!stage_b_blind_topup_allows())"), 2)
        first_guard = source.index("if (!stage_b_blind_topup_allows())")
        second_guard = source.index(
            "if (!stage_b_blind_topup_allows())", first_guard + 1
        )
        self.assertLess(
            second_guard,
            source.index("[*] STAGE_C STEP prime_begin"),
        )

    def test_uar_fast_path_weights_log_dominant_candidates(self):
        source = (
            REPO / "exploit/src/chains/uar/uar_umh.c"
        ).read_text(encoding="utf-8")
        stage_b = (
            REPO / "exploit/src/chains/uar/stageb_umh.inc"
        ).read_text(encoding="utf-8")
        decoy = (
            REPO / "exploit/src/chains/uar/decoy_umh.inc"
        ).read_text(encoding="utf-8")

        self.assertIn("#define FAST_LEAD_WEIGHT 8U", source)
        self.assertIn("#define FAST_POOL_WEIGHT 32U", source)
        self.assertIn(
            "static unsigned int fast_pool_spec_index(unsigned int start,",
            source,
        )
        specs = source.index("} stage_a_fast_specs[] = {")
        storm64 = source.index(
            "{ 32768, 32, 1000, 0, 0, 0, 0, 64 },", specs
        )
        storm40 = source.index(
            "{ 32768, 24, 1000, 0, 0, 0, 0, 40 },", specs
        )
        self.assertLess(storm64, storm40)
        self.assertIn("fast_pool_spec_index(fast_spec, stage_a_fast_count,", source)
        self.assertIn("fast_index, 1U, FAST_LEAD_WEIGHT);", source)
        self.assertEqual(
            source.count(
                "fast_count, fast_index, 2U,\n"
                "                                         FAST_POOL_WEIGHT)];"
            ),
            2,
        )
        self.assertNotIn("(fast_stage_a_spec + fast_index) % 2", source)

        self.assertNotIn("fsync(1);", stage_b)
        self.assertIn("stage_b_acquire_spray_cache", stage_b)
        self.assertNotIn("build_socket_array(&st->spray_fds", stage_b)
        self.assertIn("SB PHASES", stage_b)
        self.assertIn("SB TRY_TOTAL", source)
        self.assertIn("#define GUARD_BUILD_THREADS      8U", stage_b)
        self.assertIn("static int guard_establish_all", stage_b)
        self.assertIn("static int guard_pair_open", stage_b)
        self.assertNotIn("guard_establish(st,", stage_b)
        self.assertEqual(stage_b.count("guard_establish_all("), 4)
        self.assertIn(
            "if (ds != decoys->count)\n            goto decoy_incomplete;",
            stage_b,
        )
        self.assertIn("DECOY_SHORTFALL", decoy)
        self.assertIn("if (d->count != want) {", decoy)
        self.assertIn(
            "static void decoy_dispose_after_purge(struct decoy_set *d)",
            decoy,
        )
        self.assertIn(
            "read_sock_mem(rx, &rmem, &backlog) != 0 || rmem == 0U",
            decoy,
        )
        self.assertIn("DECOY_DISPOSE_AFTER_PURGE", decoy)
        self.assertIn(
            "static int stage_b_pick_cleanup_cpu(", stage_b
        )
        self.assertIn("if (!reclaim)\n            return cpu;", stage_b)
        self.assertEqual(stage_b.count("stage_b_pin_cleanup(cpus);"), 5)
        self.assertEqual(
            source.count("decoy_dispose_after_purge(&decoys);"), 4
        )
        self.assertNotIn("decoy_close_clean(&decoys);", source)

    def test_local_uar_cleans_proof_and_uses_root_boot_claim_copy(self):
        source = (
            REPO / "exploit/src/chains/uar/uar_umh.c"
        ).read_text(encoding="utf-8")
        backend = (
            REPO
            / "app/app/src/main/java/com/snothin/ghostsam/data/channel/LocalUarBackend.kt"
        ).read_text(encoding="utf-8")
        contract = (
            REPO / "app/app/src/main/java/com/snothin/ghostsam/data/Contract.kt"
        ).read_text(encoding="utf-8")
        bootclaim = (
            REPO / "exploit/src/series/s9380/bootclaim.c"
        ).read_text(encoding="utf-8")
        stage_b = (
            REPO / "exploit/src/chains/uar/stageb_umh.inc"
        ).read_text(encoding="utf-8")

        self.assertIn("UAR_ROOT_PROOF_ENV", source)
        self.assertIn("GHOSTSAM_ROOT_PROOF_PATH", source)
        self.assertIn("uar_make_proof_path", source)
        self.assertIn("nonce=%016", source)
        self.assertIn("O_NOFOLLOW", source)
        self.assertIn("O_NONBLOCK", source)
        self.assertIn("GHOSTSAM_BOOT_CLAIM_OK", source)
        self.assertIn("ROOT_MIRROR_WARN rc=$rc", source)
        self.assertIn("rc = uar_run_root_command(cmd, NULL);", source)
        self.assertIn("GHOSTSAM_KSUD_COPY_OK", source)
        self.assertIn("cmp -s '%s' '%s'", source)
        self.assertNotIn("mkdir -m 0711 /data/adb", source)
        self.assertLess(
            source.index("if (!S_ISREG(st->st_mode)"),
            source.index("n = read(fd, buf"),
        )
        self.assertNotIn("chmod 0711 /data/adb", source)
        self.assertIn("ROOT_FAIL root_proof validation failed", source)
        self.assertIn("rm -f -- /data/local/tmp/root_proof", source)
        self.assertIn("ROOT_CLEANUP_WARN root_proof remains", source)
        self.assertIn("BOOT_STATE_ROOT_PATH", source)
        self.assertIn("chcon u:object_r:system_data_root_file:s0", source)
        self.assertNotIn(
            "cat '%s' > /data/local/tmp/ghostsam-boot.log",
            source,
        )
        self.assertIn("const val ROOT_PROOF", contract)
        self.assertIn('const val ENV_ROOT_PROOF = "GHOSTSAM_ROOT_PROOF_PATH"', contract)
        self.assertIn("Contract.ENV_ROOT_PROOF", backend)
        self.assertIn("Contract.ROOT_PROOF", backend)
        self.assertIn(
            "processEnv[Contract.ENV_ROOT_PROOF] = Contract.ROOT_PROOF",
            backend,
        )
        self.assertIn("root_proof.", backend)
        self.assertIn("const char *paths[3]", bootclaim)
        self.assertIn("BOOT_STATE_ROOT_PATH", bootclaim)
        self.assertNotIn("write_root_proof", stage_b)
        self.assertNotIn("/data/local/tmp/root_proof", stage_b)

    def test_boot_probe_checks_private_and_backend_candidates(self):
        probe = (
            REPO
            / "app/app/src/main/java/com/snothin/ghostsam/data/exploit/BootStateProbe.kt"
        ).read_text(encoding="utf-8")
        preflight = (
            REPO
            / "app/app/src/main/java/com/snothin/ghostsam/data/exploit/PreflightResolver.kt"
        ).read_text(encoding="utf-8")
        model = (
            REPO
            / "app/app/src/main/java/com/snothin/ghostsam/data/exploit/ExploitViewModel.kt"
        ).read_text(encoding="utf-8")
        backend = (
            REPO
            / "app/app/src/main/java/com/snothin/ghostsam/data/channel/LocalUarBackend.kt"
        ).read_text(encoding="utf-8")

        self.assertIn("private val localUarState", probe)
        self.assertIn("private suspend fun candidates()", probe)
        self.assertIn("suspend fun claimed()", probe)
        self.assertIn("states.firstOrNull { it.bootId == token && modeMatches(it) }", probe)
        self.assertIn("return boot.claimed()", preflight)
        self.assertIn("LocalUarBackend.readBootState(context)", model)
        self.assertIn("internal fun readBootState(context: Context)", backend)

    def test_successful_late_load_cleans_public_stage_and_stops_daemon(self):
        daemon = (
            REPO / "exploit/src/common/su_daemon.h"
        ).read_text(encoding="utf-8")
        channel = (
            REPO
            / "app/app/src/main/java/com/snothin/ghostsam/data/channel/SuDaemonChannel.kt"
        ).read_text(encoding="utf-8")
        success = daemon.split(
            "int status = run_kernelsu_late_load(conn);", 1
        )[1].split("} else {", 1)[0]

        self.assertIn("unlink(sock_path)", success)
        self.assertIn("unlink(KSUD_PATH)", success)
        self.assertIn("unlink(STAGE_PATH)", success)
        self.assertIn("pid_t daemon_pid = getpid()", daemon)
        self.assertIn("serve_one(conn, daemon_pid)", daemon)
        self.assertIn("kill(daemon_pid, SIGTERM)", success)
        self.assertNotIn("kill(-", success)
        self.assertIn("if (result.second == 0) invalidateCache()", channel)

    def test_local_uar_uses_private_socket_without_chmoding_local_tmp(self):
        daemon_source = (
            REPO / "exploit/src/common/su_daemon.c"
        ).read_text(encoding="utf-8")
        daemon = (
            REPO / "exploit/src/common/su_daemon.h"
        ).read_text(encoding="utf-8")
        paths = (
            REPO / "exploit/src/common/runtime_paths.h"
        ).read_text(encoding="utf-8")
        client = (
            REPO / "exploit/src/common/ksu_client.c"
        ).read_text(encoding="utf-8")
        umh = (
            REPO / "exploit/src/chains/uar/uar_umh.c"
        ).read_text(encoding="utf-8")
        backend = (
            REPO
            / "app/app/src/main/java/com/snothin/ghostsam/data/channel/LocalUarBackend.kt"
        ).read_text(encoding="utf-8")
        local_su = (
            REPO
            / "app/app/src/main/java/com/snothin/ghostsam/data/channel/LocalSuDaemon.kt"
        ).read_text(encoding="utf-8")
        contract = (
            REPO / "app/app/src/main/java/com/snothin/ghostsam/data/Contract.kt"
        ).read_text(encoding="utf-8")

        self.assertNotIn('chmod("/data/local/tmp", 0777)', daemon)
        self.assertNotIn("daemon: chmod /data/local/tmp", daemon)
        self.assertIn(
            "stat(ADB_DIR, &adb_st) != 0 && mkdir(ADB_DIR, 0711) == 0",
            daemon,
        )
        self.assertIn("set_adb_selinux_ctx();", daemon)
        self.assertNotIn("(void)mkdir(ADB_DIR, 0711);\n  set_adb_selinux_ctx();", daemon)
        self.assertIn("ghostsam_sock_path_from", paths)
        self.assertIn('"/temp_su.sock"', paths)
        self.assertIn('setenv("GHOSTSAM_UAR_HELPER", argv[0], 0)', daemon_source)
        self.assertIn("daemon_socket_path()", daemon)
        self.assertIn("ghostsam_sock_path_from", client)
        self.assertIn("uar_su_sock_path()", umh)
        self.assertNotIn("ksu_stage_load()", umh)
        self.assertIn('const val ENV_SU_SOCKET = "GHOSTSAM_SU_SOCK_PATH"', contract)
        self.assertIn("Contract.ENV_SU_SOCKET", backend)
        self.assertIn("LocalSuDaemon.configure(socketPath(context))", backend)
        self.assertIn("derivedLocalUarPath()", local_su)
        self.assertIn("LocalSocketAddress(path", local_su)
        self.assertIn("import android.os.Process as AndroidProcess", local_su)
        self.assertIn("AndroidProcess.myUid()", local_su)
        self.assertNotIn("import android.os.Process\n", local_su)
        self.assertIn("LocalSocketProcess(private val socket: LocalSocket) : Process()", local_su)

    def test_uar_profile_has_exact_then_compatible_fallback(self):
        source = (
            REPO / "exploit/src/chains/uar/uar_profile.c"
        ).read_text(encoding="utf-8")
        header = (
            REPO / "exploit/src/chains/uar/uar_profile.h"
        ).read_text(encoding="utf-8")
        umh = (
            REPO / "exploit/src/chains/uar/uar_umh.c"
        ).read_text(encoding="utf-8")

        self.assertIn('sscanf(release, "%d.%d%n"', source)
        self.assertIn('static const char marker[] = "-abogki"', source)
        self.assertIn("profile_release_parse", source)
        self.assertIn("profile_releases_compatible", source)
        self.assertIn("profile_release_distance", source)
        self.assertIn("profile_candidate_preferred", source)
        self.assertIn("candidate_dist != best_dist", source)
        self.assertIn("candidate->verified > best->verified", source)
        self.assertNotIn("ambiguous compatible built-in profiles", source)
        self.assertIn("p->verified = 0", source)
        self.assertIn("match=%s verified=%u", umh)
        self.assertIn("Compatible fallback hits have verified cleared", header)

    def test_stage_bc_has_decoy_safe_miss_path(self):
        decoy = (
            REPO / "exploit/src/chains/uar/decoy_umh.inc"
        ).read_text(encoding="utf-8")
        stage_b = (
            REPO / "exploit/src/chains/uar/stageb_umh.inc"
        ).read_text(encoding="utf-8")
        source = (
            REPO / "exploit/src/chains/uar/uar_umh.c"
        ).read_text(encoding="utf-8")

        for token in (
                "decoy_prepare", "decoy_arm_l", "decoy_fire_b",
                "decoy_park", "decoy_close_clean",
                "decoy_keeper_hold_fds_spread"):
            self.assertIn(token, decoy)
        self.assertIn("DECOY_ARM_L", stage_b)
        self.assertIn("DECOY_FIRE", stage_b)
        self.assertIn("DECOY_INCOMPLETE", stage_b)
        self.assertIn("DECOY_L_CPU", decoy)
        self.assertIn("DECOY_B_CPU", decoy)
        self.assertIn("decoy_cpu_listed", decoy)
        self.assertIn("#define DECOY_PAIRS_DEFAULT 8192U", decoy)
        self.assertIn("#define DECOY_NONFOCUS_MIN 192U", decoy)
        self.assertIn("#define DECOY_OLD_EARLY_PAIRS 1024U", decoy)
        self.assertIn(
            "const int exclude_l[2] = { cpus[0], cpus[3] };", stage_b
        )
        self.assertIn("decoy_arm_l(decoys, exclude_l, 2U)", stage_b)
        self.assertIn(
            "decoy_fire_b_early(decoys, cpus[3], decoy_early)", stage_b
        )
        hazard = stage_b.index("/* Hazardous root acquired")
        close_q = stage_b.index("[*] SB STEP close_q", hazard)
        close_q_done = stage_b.index("st->race.q_fd = -1;", close_q)
        early_b = stage_b.index(
            "decoy_fire_b_early(decoys, cpus[3], decoy_early)",
            close_q_done,
        )
        restore_q = stage_b.index(
            "if (pin_cpu(cpus[0]) != 0)", early_b
        )
        check_early = stage_b.index(
            "if (ds != decoy_early)", early_b
        )
        self.assertLess(close_q_done, early_b)
        self.assertLess(restore_q, check_early)
        self.assertIn(
            "decoy_fire_b(decoys, &cpus[0], 1U, cpus[3],", stage_b
        )
        self.assertIn(
            "if (ds != decoys->count ||\n"
            "            decoys->ooo < decoys->count ||\n"
            "            decoys->err_pairs != 0U ||\n"
            "            decoys->incomplete)",
            stage_b,
        )
        self.assertIn(
            "d->err_pairs = d->count;\n"
            "\t\td->incomplete = true;",
            decoy,
        )
        self.assertIn(
            "if (pin_cpu(cpus[0]) != 0)\n        goto fatal;", stage_b
        )
        self.assertIn("STAGEB_SAFE_MISS", source)
        self.assertIn("STAGEC_SAFE_MISS", source)
        self.assertIn("FAST_STAGE_A_MISS; continuing generic fallback", source)
        self.assertNotIn("FAST_STAGE_A_EXHAUSTED", source)
        self.assertIn("#define MAX_WRITE_TRIALS       64U", source)
        self.assertIn("#define WRITE_SPARE_TARGET     2048U", source)
        self.assertEqual(source.count("trial < MAX_WRITE_TRIALS"), 2)
        self.assertIn("spare_target = WRITE_SPARE_TARGET;", stage_b)
        self.assertIn("#define BLIND_TOPOUT_DEFAULT   1024U", stage_b)
        self.assertIn("#define BLIND_SPARES_MAX       131072U", stage_b)
        self.assertIn(
            "{ 32768, 50,     0, 1000, 0, 0, 0, 0, 80 },",
            stage_b,
        )
        self.assertIn("preferred && preferred->lead_ns == 0U", source)
        self.assertIn("timing.lead_ns = 0U;", source)
        self.assertNotIn("fixed_attempt", source)

    def test_stage_b_cleanup_pins_cleanup_cpu_before_parking(self):
        stage_b = (
            REPO / "exploit/src/chains/uar/stageb_umh.inc"
        ).read_text(encoding="utf-8")
        park = "stage_b_park_held(st, true);"
        pin = "stage_b_pin_cleanup(cpus);"
        hazardous = stage_b.index("/* Hazardous root acquired")
        tail = stage_b[hazardous:]

        # Every post-hazard park must happen on the cleanup CPU, not q_cpu.
        self.assertEqual(tail.count(park), 4)
        cursor = 0
        for _ in range(4):
            at = tail.index(park, cursor)
            self.assertTrue(tail[:at].rstrip().endswith(pin))
            cursor = at + len(park)

        miss = stage_b.split("static void stage_b_cleanup_miss", 1)[1]
        self.assertLess(miss.index(pin), miss.index("close_guard_pairs(st);"))

    def test_stage_b_retires_applied_spray_to_keepers(self):
        stage_b = (
            REPO / "exploit/src/chains/uar/stageb_umh.inc"
        ).read_text(encoding="utf-8")
        body = stage_b.split("static void stage_b_release_spray_cache", 1)[1]
        body = body.split("\n}\n", 1)[0]

        self.assertIn("if (st->spray_applied != 0U && total != 0U)", body)
        self.assertIn("decoy_keeper_hold_fds_spread(", body)
        self.assertIn("SPRAY_RETIRED", body)
        self.assertLess(
            body.index("decoy_keeper_hold_fds_spread("),
            body.index("close_fd_array(&g_stage_b_spray_cache.fds"),
        )

    def test_stage_b_fires_decoy_b_after_qcpu_only_spray_and_before_purge(self):
        stage_b = (
            REPO / "exploit/src/chains/uar/stageb_umh.inc"
        ).read_text(encoding="utf-8")
        tail = stage_b[stage_b.index("/* Hazardous root acquired"):]

        spray_q = tail.index("SB STEP spray_q")
        decoy = tail.index("SB STEP decoy_fire_b")
        purge = tail.index("SB STEP purge")
        self.assertLess(spray_q, decoy)
        self.assertLess(decoy, purge)
        self.assertNotIn("spray_rest", tail)
        self.assertIn("#define SPRAY_CPU_COUNT        1U", stage_b)
        self.assertIn(
            "#define SPRAY_TOTAL            (SPRAY_CPU_COUNT * SPRAY_PER_CPU)",
            stage_b,
        )

    def test_stage_bc_rearms_flush_guards_and_keeps_pool_armed_through_reclaim(self):
        stage_b = (
            REPO / "exploit/src/chains/uar/stageb_umh.inc"
        ).read_text(encoding="utf-8")
        source = (
            REPO / "exploit/src/chains/uar/uar_umh.c"
        ).read_text(encoding="utf-8")

        self.assertIn("#define FLUSH_GUARD_DEFAULT    16384U", stage_b)
        self.assertIn("#define FLUSH_GUARD_MIN        512U", stage_b)
        self.assertIn("#define FLUSH_GUARD_MAX        16384U", stage_b)
        self.assertIn("GHOSTSAM_UAR_FLUSH_GUARDS", stage_b)
        self.assertIn("flush_fit_count", stage_b)
        self.assertIn("#define GUARD_BITMAP_WORDS", stage_b)
        self.assertIn("#define SPRAY_PER_CPU          8192U", stage_b)
        self.assertIn("FLUSH_POOL ready pairs=", stage_b)
        self.assertIn("FLUSH_REARM pairs=", stage_b)
        self.assertNotIn("flush_pool_disarm", stage_b)
        rearm_body = stage_b.split("static int flush_pool_rearm_hook", 1)[1]
        rearm_body = rearm_body.split("\n}\n", 1)[0]
        self.assertIn("stage_b_pick_cleanup_cpu(cpus)", rearm_body)
        self.assertLess(
            rearm_body.index("stage_b_pick_cleanup_cpu(cpus)"),
            rearm_body.index("arm_guards(&g_flush_stage"),
        )
        self.assertIn(
            "drain_cpu = stage_b_pick_cleanup_cpu(cpus);", rearm_body
        )
        self.assertNotIn("g_uar_race_pre_go", source)
        self.assertNotIn("g_uar_race_pre_go", stage_b)
        self.assertNotIn("GHOSTSAM_UAR_FORCE_BLIND", stage_b)
        once = stage_b.index("static int run_stage_b_once")
        prepare = stage_b.index("err = flush_pool_prepare(cpus[0]);", once)
        rearm = stage_b.index("err = flush_pool_rearm_hook(cpus);", prepare)
        guards = stage_b.index("st->listener = make_block_listener_v4", rearm)
        race = stage_b.index("err = run_race(", guards)
        self.assertLess(prepare, rearm)
        self.assertLess(rearm, guards)
        self.assertLess(guards, race)
        drain = stage_b.index(
            "err = drain_range(st, 0, FIRST_DRAIN_COUNT);",
            stage_b.index("static int run_stage_b_once"),
        )
        reclaim = stage_b.index(
            "err = reclaim_reserved_guards(st, cpus);", drain
        )
        self.assertLess(drain, reclaim)
        self.assertIn(
            "stage_b_pin_cleanup(cpus);\n"
            "    stage_b_retire_blind_pools(st);",
            stage_b,
        )
        no_topout = stage_b.index("return STAGE_B_RC_NO_TOPOUT;", once)
        self.assertIn("stage_b_cleanup_miss(st, cpus);", stage_b[
            stage_b.rindex("if (spare_target > remaining)", once, no_topout):
            no_topout
        ])
        predrain_error = stage_b.index(
            'fprintf(stdout, "uar: [!] predrain sockets:', once
        )
        self.assertIn("stage_b_cleanup_miss(st, cpus);", stage_b[
            predrain_error:stage_b.index("return -1;", predrain_error)
        ])

    def test_flush_pool_topup_only_between_full_sweeps(self):
        stage_b = (
            REPO / "exploit/src/chains/uar/stageb_umh.inc"
        ).read_text(encoding="utf-8")

        self.assertIn("#define FLUSH_TOPUP_COUNT      256U", stage_b)
        self.assertIn("#define FLUSH_SWEEP_INTERVAL   4U", stage_b)
        self.assertIn("static unsigned int g_flush_rearm_calls;", stage_b)
        rearm_body = stage_b.split("static int flush_pool_rearm_hook", 1)[1]
        rearm_body = rearm_body.split("\n}\n", 1)[0]
        self.assertIn(
            "(g_flush_rearm_calls % FLUSH_SWEEP_INTERVAL) == 0U", rearm_body
        )
        self.assertIn(
            "pairs = sweep ? g_flush_stage.pairs_made : FLUSH_TOPUP_COUNT;",
            rearm_body,
        )
        self.assertIn("FLUSH_POOL topup drain failed", rearm_body)
        self.assertIn("FLUSH_REARM pairs=%u cpu=%u ms=%", rearm_body)
        self.assertIn(" g_flush_rearm_calls++;", rearm_body)
        # Full drain must stay on the cleanup CPU and only run on sweeps.
        sweep_idx = rearm_body.index("if (sweep && g_flush_pool_armed)")
        cleanup_idx = rearm_body.index(
            "drain_cpu = stage_b_pick_cleanup_cpu(cpus);"
        )
        self.assertLess(sweep_idx, cleanup_idx)
        self.assertLess(
            cleanup_idx,
            rearm_body.index("err = pin_cpu((int)g_flush_pool_cpu);"),
        )

    def test_safe_miss_disposes_decoy_pool_after_purge(self):
        source = (
            REPO / "exploit/src/chains/uar/uar_umh.c"
        ).read_text(encoding="utf-8")
        for marker in ("STAGEB_SAFE_MISS", "STAGEC_SAFE_MISS"):
            at = source.index(marker)
            window = source[source.rindex("if (decoy_ready)", 0, at):at]
            self.assertIn("decoy_dispose_after_purge(&decoys);", window, marker)
            self.assertNotIn("decoy_park(&decoys);", window, marker)

    def test_stage_bc_pcp_prep_before_final_guard_drain(self):
        stage_b = (
            REPO / "exploit/src/chains/uar/stageb_umh.inc"
        ).read_text(encoding="utf-8")

        self.assertIn("#define SB_PCP_PREP_MB_DEFAULT 64UL", stage_b)
        self.assertIn("GHOSTSAM_UAR_PCP_PREP_MB", stage_b)
        self.assertIn("SB PCP_PREP mb=", stage_b)
        self.assertIn("static void sb_pcp_release_qcpu(void)", stage_b)
        self.assertIn("madvise(g_sb_pcp_buf, g_sb_pcp_len, MADV_DONTNEED)",
                      stage_b)
        once = stage_b.index("static int run_stage_b_once")
        reclaim = stage_b.index(
            "err = reclaim_reserved_guards(st, cpus);", once
        )
        prep = stage_b.index("sb_pcp_prep_qcpu();", reclaim)
        drain_guards = stage_b.index('SB STEP drain_guards', prep)
        spray = stage_b.index('SB STEP spray_q', drain_guards)
        self.assertLess(reclaim, prep)
        self.assertLess(prep, drain_guards)
        self.assertLess(drain_guards, spray)
        pin_def = stage_b.index(
            "static void stage_b_pin_cleanup(const int cpus"
        )
        pin_body = stage_b[pin_def:stage_b.index("\n}\n", pin_def)]
        self.assertIn("sb_pcp_release_qcpu();", pin_body)
        self.assertLess(
            pin_body.index("pin_cpu(cleanup_cpu)"),
            pin_body.index("sb_pcp_release_qcpu();"),
        )

    def test_stage_b_2141_prime_anon_fake_and_pool_donor(self):
        stage_b = (
            REPO / "exploit/src/chains/uar/stageb_umh.inc"
        ).read_text(encoding="utf-8")

        # upstream 2.1.41 order-2 free_count priming + anon fake page spray
        self.assertIn("#define SB_PRIME_MB_DEFAULT    16UL", stage_b)
        self.assertIn("GHOSTSAM_UAR_PRIME_PCP_MB", stage_b)
        self.assertIn("SB PRIME_PREPARED mb=", stage_b)
        self.assertIn("SB PRIME_FIRED mb=", stage_b)
        self.assertIn("F_SETPIPE_SZ, 1 << 20", stage_b)
        self.assertIn("#define SB_ANON_FAKE_MB_DEFAULT 128UL", stage_b)
        self.assertIn("GHOSTSAM_UAR_ANON_FAKE_MB", stage_b)
        self.assertIn("SB ANON_FAKE_SPRAY mb=", stage_b)

        once = stage_b.index("static int run_stage_b_once")
        race = stage_b.index("err = run_race(&cfg, filter, cpus[3]", once)
        self.assertLess(stage_b.index("sb_prime_ensure();", once), race)
        self.assertLess(stage_b.index("sb_anon_prepare();", once), race)

        reclaim = stage_b.index(
            "err = reclaim_reserved_guards(st, cpus);", once
        )
        prep = stage_b.index("sb_pcp_prep_qcpu();", reclaim)
        prime_fire = stage_b.index("sb_prime_fire();", prep)
        drain_guards = stage_b.index("SB STEP drain_guards", prime_fire)
        spray = stage_b.index("SB STEP spray_q", drain_guards)
        anon = stage_b.index("SB STEP anon_fake_spray", spray)
        decoy = stage_b.index("SB STEP decoy_fire_b", anon)
        purge = stage_b.index("SB STEP purge", decoy)
        self.assertLess(prep, prime_fire)
        self.assertLess(prime_fire, drain_guards)
        self.assertLess(drain_guards, spray)
        self.assertLess(spray, anon)
        self.assertLess(anon, decoy)
        self.assertLess(decoy, purge)
        self.assertIn("sb_anon_spray(st->srh);", stage_b[anon:decoy])

        # the fake template must follow the active profile layout instead of
        # the upstream kernel's hard-coded 0xf8 (s9380 fclone span is 0xf0)
        spray_def = stage_b.index("static void sb_anon_spray(")
        spray_body = stage_b[spray_def:stage_b.index("\n}\n", spray_def)]
        self.assertIn("g_prof.fclones_skb2_off", spray_body)
        self.assertIn("g_prof.fclones_ref_off", spray_body)
        self.assertIn("srh + fake_off, span", spray_body)
        self.assertIn("for (k = 0; k < 8U; k++)", spray_body)

        # upstream 2.1.41 pool donor drain
        self.assertIn("#define FLUSH_DONOR_DEFAULT    1024U", stage_b)
        self.assertIn("GHOSTSAM_UAR_POOL_DONOR", stage_b)
        self.assertIn("POOL_DONOR_DRAINED count=", stage_b)
        self.assertIn("drain_range_rev(&g_flush_stage, 0U, donor)", stage_b)
        self.assertIn("g_flush_live_start", stage_b)

    def test_uar_apk_payload_test_verifies_embedded_runner(self):
        script = (
            REPO / "tools/uar_apk_payload_test.ps1"
        ).read_text(encoding="utf-8")
        self.assertIn("build gsuar: phony", script)
        self.assertIn("Refusing stale payload", script)
        self.assertIn("Template APK is older than app source", script)
        self.assertIn("Packaged libgsuar.so hash mismatch", script)
        self.assertIn("Signed APK libgsuar.so hash mismatch", script)
        self.assertIn("function Get-ZipEntrySha256Hex", script)
        self.assertIn("(embedded copy verified)", script)

    def test_app_hosted_uar_runs_without_adb(self):
        backend = (
            REPO
            / "app/app/src/main/java/com/snothin/ghostsam/data/channel/LocalUarBackend.kt"
        ).read_text(encoding="utf-8")
        runtime = (
            REPO
            / "app/app/src/main/java/com/snothin/ghostsam/data/channel/ExploitBackend.kt"
        ).read_text(encoding="utf-8")
        cmake = (
            REPO / "app/app/src/main/cpp/CMakeLists.txt"
        ).read_text(encoding="utf-8")
        gradle = (REPO / "app/app/build.gradle.kts").read_text(encoding="utf-8")
        umh = (
            REPO / "exploit/src/chains/uar/uar_umh.c"
        ).read_text(encoding="utf-8")
        bootclaim = (
            REPO / "exploit/src/series/s9380/bootclaim.c"
        ).read_text(encoding="utf-8")
        root_verifier = (
            REPO / "app/app/src/main/java/com/snothin/ghostsam/data/exploit/RootVerifier.kt"
        ).read_text(encoding="utf-8")
        home_evidence = (
            REPO / "app/app/src/main/java/com/snothin/ghostsam/ui/screen/HomeEvidence.kt"
        ).read_text(encoding="utf-8")
        stdout_drain = (
            REPO / "app/app/src/main/java/com/snothin/ghostsam/data/exploit/ProcessStdoutDrain.kt"
        ).read_text(encoding="utf-8")
        view_model = (
            REPO / "app/app/src/main/java/com/snothin/ghostsam/data/exploit/ExploitViewModel.kt"
        ).read_text(encoding="utf-8")
        boot_probe = (
            REPO / "app/app/src/main/java/com/snothin/ghostsam/data/exploit/BootStateProbe.kt"
        ).read_text(encoding="utf-8")
        preflight = (
            REPO / "app/app/src/main/java/com/snothin/ghostsam/data/exploit/PreflightResolver.kt"
        ).read_text(encoding="utf-8")
        settings_screen = (
            REPO / "app/app/src/main/java/com/snothin/ghostsam/ui/screen/SettingsScreen.kt"
        ).read_text(encoding="utf-8")

        self.assertIn("LocalUarBackend(context)", runtime)
        self.assertIn('RUNNER_NAME = "libgsuar.so"', backend)
        self.assertIn("ProcessBuilder(runner.absolutePath)", backend)
        self.assertIn("GHOSTSAM_UAR_HELPER", backend)
        self.assertIn("GHOSTSAM_KSUD_SOURCE", backend)
        self.assertIn("GHOSTSAM_BOOT_STATE_PATH", backend)
        self.assertIn("add_executable(gsuar", cmake)
        self.assertIn('OUTPUT_NAME "gsuar"', cmake)
        self.assertIn(
            'RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}"',
            cmake,
        )
        self.assertIn("useLegacyPackaging = true", gradle)
        self.assertIn("GHOSTSAM_UAR_HELPER", umh)
        self.assertIn("GHOSTSAM_KSUD_SOURCE", umh)
        self.assertIn("GHOSTSAM_BOOT_STATE_PATH", bootclaim)
        self.assertIn("BOOT_STATE_PATH", bootclaim)
        self.assertIn("LOG_MODE_NOKSU", bootclaim)
        self.assertIn("backend.kind == ExecutionMode.Local && boot.succeeded()", root_verifier)
        self.assertIn("pollUntilActive(channelConnected, localUar)", home_evidence)
        self.assertIn("state?.status == \"0\"", home_evidence)
        self.assertIn("captureDelta", stdout_drain)
        self.assertIn("takeDelta()", view_model)
        self.assertIn("useLocalUar = scheme == PayloadScheme.Uar && profileId == null", view_model)
        self.assertIn("SystemClock.elapsedRealtime() / 1_000L", boot_probe)
        self.assertIn(
            "SettingsPrefs.payloadScheme(context) != PayloadScheme.Uar",
            preflight,
        )
        self.assertIn(
            "!standaloneRoute && state.payloadScheme != PayloadScheme.Uar",
            settings_screen,
        )


if __name__ == "__main__":
    unittest.main()

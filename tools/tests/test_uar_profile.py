from __future__ import annotations

import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
REPO = TOOLS.parent
WORK = REPO.parent
KERNEL = WORK / "kernels" / "s26ultra_kernel.bin"
KALLSYMS = WORK / "kernels" / "s26ultra_kallsyms.txt"
BOOT_IMG = WORK / "kernels" / "s26ultra_boot.img"
UAR_PROFILE_TOOL = TOOLS / "uar_profile.py"
UAR_TO_C_TOOL = TOOLS / "uar_profiles_to_c.py"
PROFILE_JSON = (REPO / "exploit" / "profiles" / "uar" / "s26" /
                "s948u1-s948usqu6zzku-6.12.69.json")
BUILTIN_INC = (REPO / "exploit" / "src" / "chains" / "uar" /
               "uar_builtin_profiles.inc")

sys.path.insert(0, str(TOOLS))
import uar_profile as up  # noqa: E402
import uar_profiles_to_c as conv  # noqa: E402

HAVE_KERNEL = KERNEL.is_file() and KALLSYMS.is_file()
EXPECTED_RELEASE = "6.12.69-android16-6-p964381c-abogkiS948USQU6ZZKU-4k"
LABEL = "SM-S948U1 CP4A.261205.008 6.12.69"
BUILD = "S948USQU6ZZKU"


def _synthetic_profile() -> dict:
    p: dict = {}
    for key, is_str in up.PROFILE_FIELDS:
        if is_str:
            p[key] = {"cve": up.CVE, "release": EXPECTED_RELEASE,
                      "arch": "arm64", "label": LABEL}.get(key, "")
        elif key in up.ULL_KEYS:
            p[key] = 0
        else:
            p[key] = 1
    p.update({
        "format": 1,
        "verified": 0,
        "page_size": 4096,
        "slide_align": up.SLIDE_ALIGN,
        "slide_min": up.SLIDE_MIN,
        "slide_max": up.SLIDE_MAX,
        "heap_va_min": up.HEAP_VA_MIN,
        "heap_va_max": up.HEAP_VA_MAX,
        "sym_anon_pipe_buf_ops": 0xFFFFFFC0813CBB48,
        "sym_sock_ofree": 0xFFFFFFC0810CA340,
        "sym_selinux_state": 0xFFFFFFC0829AEF18,
        "sym_module_notify_list": 0xFFFFFFC0827A76E8,
        "sym_tracepoint_sys_exit": 0xFFFFFFC0828BCCC0,
        "selinux_enforcing_off": 0,
        "phle_kobj_delta": 0,
        "cred_uid_off": 8,
        "cred_euid_off": 24,
        "cred_securebits_off": 40,
        "cred_cap_effective_off": 64,
        "cred_cap_bset_off": 72,
        "sk_omem_alloc_off": 368,
        "tcp_ooo_queue_off": 1616,
        "tracepoint_funcs_off": 72,
        "module_notify_head_off": 64,
        "txopt_size": 64,
        "skb_sk_off": 24,
        "skb_destructor_off": 96,
        "skb_fclone_byte_off": 126,
        "skb_truesize_off": 232,
        "skb_users_off": 236,
        "fclones_skb2_off": 248,
        "fclones_ref_off": 496,
        "binder_pid_off": 64,
        "binder_cred_off": 80,
        "binder_self_off": 128,
        "binder_obj_align": 1024,
        "pipe_buffer_size": 40,
        "pipe_buffer_ops_off": 16,
        "fast_stage_a_map": 0,
        "fast_stage_a_spec": 0,
        "fast_stage_a_attempts": 0,
        "fast_stage_b_spec": 0,
        "fast_stage_c_spec": 0,
        "fast_write_attempts": 0,
    })
    return p


class ProfileSchemaTests(unittest.TestCase):
    """Schema round-trip tests that do not need the kernel image."""

    def test_key_set_and_order_match_profile_c(self):
        expected = [k for k, _ in up.PROFILE_FIELDS]
        self.assertEqual(len(expected), 80)
        self.assertEqual(expected[:8], [
            "format", "cve", "release", "arch", "label", "verified",
            "page_size", "slide_align"])
        self.assertEqual(expected[-1], "fast_write_attempts")
        self.assertEqual(len(set(expected)), len(expected))

    def test_json_round_trip(self):
        profile = _synthetic_profile()
        up.validate_profile(profile)
        text = up.dump_profile(profile)
        loaded = json.loads(text)
        self.assertEqual(list(loaded.keys()), [k for k, _ in up.PROFILE_FIELDS])
        up.validate_profile(loaded)
        # 64-bit fields serialize as hex strings, small offsets decimal.
        self.assertTrue(loaded["sym_selinux_state"].startswith("0x"))
        self.assertEqual(loaded["slide_align"], "0x200000")
        self.assertIsInstance(loaded["cred_uid_off"], int)
        self.assertEqual(text, up.dump_profile(profile))
        self.assertEqual(json.loads(up.dump_profile(loaded)), loaded)

    def test_s9380_oneui9_profile_is_device_verified(self):
        path = (REPO / "exploit" / "profiles" / "uar" / "s9380" /
                "s9380-fdzl4-6.6.127.json")
        profile = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(
            profile["release"],
            "6.6.127-android15-8-pf6bcb69-abogkiS9380ZCUFDZL4-4k",
        )
        self.assertEqual(profile["chain"], "umh-61821")
        self.assertEqual(profile["verified"], 1)
        self.assertEqual(profile["slide_min"], "0x0")
        up.validate_profile(profile)
        series_table = (
            REPO / "app/app/src/main/java/com/snothin/ghostsam/data/device/"
            "SeriesTable.kt"
        ).read_text(encoding="utf-8")
        self.assertIn('"S9380ZCSDCZH1"', series_table)
        self.assertIn('"S9380ZCUFDZL4"', series_table)

    def test_invalid_profile_rejected(self):
        bad = _synthetic_profile()
        del bad["sym_sock_ofree"]
        with self.assertRaises(up.ProfileError):
            up.validate_profile(bad)

        bad = _synthetic_profile()
        bad["skb_users_off"] = bad["skb_truesize_off"] + 8
        with self.assertRaises(up.ProfileError):
            up.validate_profile(bad)

        bad = _synthetic_profile()
        bad["sym_sock_ofree"] = "0x1234"
        with self.assertRaises(up.ProfileError):
            up.validate_profile(bad)

        bad = _synthetic_profile()
        bad["pipe_buffer_ops_off"] = bad["pipe_buffer_size"]
        with self.assertRaises(up.ProfileError):
            up.validate_profile(bad)

        bad = _synthetic_profile()
        bad["fast_stage_a_map"] = 8
        bad["fast_stage_a_attempts"] = 1
        with self.assertRaises(up.ProfileError):
            up.validate_profile(bad)

        s9380_profile = (
            REPO / "exploit" / "profiles" / "uar" / "s9380"
            / "s9380-fdzl4-6.6.127.json"
        )
        base = json.loads(s9380_profile.read_text(encoding="utf-8"))

        bad = dict(base)
        bad["fast_stage_b_spec"] = 6
        bad["fast_write_attempts"] = 1
        with self.assertRaises(up.ProfileError):
            up.validate_profile(bad)

        bad = dict(base)
        bad["fast_stage_c_spec"] = 4
        bad["fast_write_attempts"] = 1
        with self.assertRaises(up.ProfileError):
            up.validate_profile(bad)

        ok = dict(base)
        ok["fast_stage_b_spec"] = 5
        ok["fast_stage_c_spec"] = 3
        ok["fast_write_attempts"] = 1
        up.validate_profile(ok)

        bad = _synthetic_profile()
        bad["cve"] = "CVE-0000-0000"
        with self.assertRaises(up.ProfileError):
            up.validate_profile(bad)


@unittest.skipUnless(HAVE_KERNEL, "target kernel/kallsyms not present")
class RealKernelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kernel, cls.kernel_meta = up.load_kernel(KERNEL)
        cls.release = up.extract_release(cls.kernel)
        cls.btf = up.load_btf(cls.kernel)
        cls.kallsyms_text = KALLSYMS.read_text(encoding="utf-8")
        cls.syms = up.parse_kallsyms(cls.kallsyms_text)
        cls.offsets = up.derive_offsets(cls.btf)

    # ---- BTF ----

    def test_btf_parse_real_kernel_offsets(self):
        o = self.offsets
        self.assertEqual(
            [o["cred_uid_off"], o["cred_euid_off"],
             o["cred_securebits_off"], o["cred_cap_effective_off"],
             o["cred_cap_bset_off"]],
            [8, 0x18, 0x28, 0x40, 0x48])
        self.assertEqual(o["tcp_ooo_queue_off"], 0x650)
        self.assertEqual(o["sk_omem_alloc_off"], 0x170)
        self.assertEqual(o["skb_destructor_off"], 0x60)
        self.assertEqual(o["fclones_ref_off"], 0x1F0)
        self.assertEqual(o["fclones_skb2_off"], 0xF8)
        self.assertEqual(o["binder_pid_off"], 0x40)
        self.assertEqual(o["binder_cred_off"], 0x50)
        self.assertEqual(o["binder_self_off"], 0x80)
        self.assertEqual(o["binder_obj_align"], 1024)
        self.assertEqual(o["skb_fclone_byte_off"], 0x7E)
        self.assertEqual(o["skb_truesize_off"], 0xE8)
        self.assertEqual(o["skb_users_off"], 0xEC)
        self.assertEqual(o["skb_sk_off"], 0x18)
        self.assertEqual(o["skb_head_off"], 0xD8)
        self.assertEqual(o["skb_nfct_off"], 0x68)
        self.assertEqual(o["skb_refdst_off"], 0x58)
        self.assertEqual(o["skb_active_extensions_off"], 0x7F)
        self.assertEqual(o["txopt_size"], 0x40)
        self.assertEqual(o["pipe_buffer_size"], 0x28)
        self.assertEqual(o["pipe_buffer_ops_off"], 0x10)
        self.assertEqual(o["selinux_enforcing_off"], 0)
        self.assertEqual(o["tracepoint_funcs_off"], 0x48)
        self.assertEqual(o["module_notify_head_off"], 0x40)
        self.assertEqual(o["sk_wmem_alloc_off"], 380)
        self.assertEqual(o["sk_rmem_alloc_off"], 192)
        self.assertEqual(o["sk_flags_off"], 96)
        self.assertEqual(o["sk_wq_off"], 256)
        self.assertEqual(o["sk_write_space_off"], 688)
        self.assertEqual(o["struct_page_size"], 64)
        self.assertEqual(up.reference_offsets(self.btf),
                         {"task_struct.sched_class": 0x418})

    def test_btf_parsed_fully(self):
        self.assertEqual(self.btf.header_offset, 0x1B4ADF8)
        self.assertGreater(len(self.btf.types) - 1, 150000)
        self.assertIsNotNone(up._find_struct(self.btf, "cred"))
        # The corrected parser consumes the complete type stream.
        self.assertEqual(self.btf.types[-1].id, len(self.btf.types) - 1)

    def test_missing_struct_field_is_rejected(self):
        with self.assertRaises(up.ProfileError):
            up._req(self.btf, "cred", "no_such_field")

    # ---- kallsyms ----

    def test_kallsyms_lookup_known_symbols(self):
        s = self.syms
        self.assertEqual(s["anon_pipe_buf_ops"], 0xFFFFFFC0813CBB48)
        self.assertEqual(s["sock_ofree"], 0xFFFFFFC0810CA340)
        self.assertEqual(s["selinux_state"], 0xFFFFFFC0829AEF18)
        self.assertEqual(s["system_unbound_wq"], 0xFFFFFFC081A82250)
        self.assertEqual(s["call_usermodehelper_exec_work"],
                         0xFFFFFFC0804BE290)
        self.assertEqual(s["init_task"], 0xFFFFFFC08270DA40)
        self.assertEqual(s["root_task_group"], 0xFFFFFFC08295F840)
        self.assertEqual(s["misc_list"], 0xFFFFFFC08283E7E8)
        self.assertEqual(s["module_notify_list"], 0xFFFFFFC0827A76E8)
        self.assertEqual(s["__tracepoint_sys_exit"], 0xFFFFFFC0828BCCC0)
        self.assertEqual(s["sock_rfree"], 0xFFFFFFC0801886D8)
        self.assertEqual(s["__sock_wfree"], 0xFFFFFFC0810C9D80)

    def test_kallsyms_accepts_reversed_columns(self):
        syms = up.parse_kallsyms("0xffffffc080000000 _text\nfoo 0x10\n")
        self.assertEqual(syms["_text"], 0xFFFFFFC080000000)
        self.assertEqual(syms["foo"], 0x10)

    def test_symbol_resolution_and_tracepoint_alias(self):
        r = up.resolve_symbols(self.syms)
        self.assertEqual(r["profile"]["sym_tracepoint_sys_exit"],
                         0xFFFFFFC0828BCCC0)
        self.assertEqual(r["names"]["sym_tracepoint_sys_exit"],
                         "__tracepoint_sys_exit")
        self.assertEqual(r["extra"]["misc_list"], 0xFFFFFFC08283E7E8)
        for _key, _name, required, _fb in up.PROFILE_SYMBOLS:
            pass
        for key, _name, required, _fb in up.PROFILE_SYMBOLS:
            if required:
                self.assertNotEqual(r["profile"][key], 0)

    def test_missing_required_symbol_rejected(self):
        syms = dict(self.syms)
        del syms["sock_ofree"]
        with self.assertRaisesRegex(up.ProfileError, "sock_ofree"):
            up.resolve_symbols(syms)

        syms = dict(self.syms)
        del syms["system_unbound_wq"]
        with self.assertRaisesRegex(up.ProfileError, "system_unbound_wq"):
            up.resolve_symbols(syms)

        syms = dict(self.syms)
        del syms["anon_pipe_buf_ops"]
        with self.assertRaisesRegex(up.ProfileError, "anon_pipe_buf_ops"):
            up.build_profile(self.btf, syms, series="s26", label=LABEL,
                             build=BUILD, embedded_release=self.release)

    def test_missing_optional_symbol_is_tolerated(self):
        syms = dict(self.syms)
        del syms["sock_rfree"]
        del syms["sock_wfree"]
        r = up.resolve_symbols(syms)
        self.assertEqual(r["extra_optional"]["sock_rfree"], 0)
        self.assertEqual(r["profile"]["sym_sock_wfree"], 0)
        profile, _summary = up.build_profile(
            self.btf, syms, series="s26", label=LABEL, build=BUILD,
            embedded_release=self.release)
        self.assertEqual(profile["sym_sock_wfree"], 0)

    def test_symbol_outside_kernel_va_rejected(self):
        syms = dict(self.syms)
        syms["sock_ofree"] = 0x1000
        with self.assertRaisesRegex(up.ProfileError, "outside"):
            up.resolve_symbols(syms)

    # ---- profile build / validation ----

    def test_build_profile_real_kernel(self):
        profile, summary = up.build_profile(
            self.btf, self.syms, series="s26", label=LABEL, build=BUILD,
            embedded_release=self.release)
        self.assertEqual(profile["format"], 1)
        self.assertEqual(profile["cve"], "CVE-2026-143204")
        self.assertEqual(profile["release"], EXPECTED_RELEASE)
        self.assertEqual(profile["arch"], "arm64")
        self.assertEqual(profile["label"], LABEL)
        self.assertEqual(profile["verified"], 0)
        self.assertEqual(profile["page_size"], 4096)
        self.assertEqual(profile["slide_align"], 0x200000)
        self.assertEqual(profile["slide_min"], 0xF8FE00000)
        self.assertEqual(profile["slide_max"], 0x2EAFA00000)
        self.assertEqual(profile["heap_va_min"], 0xFFFFFF8000000000)
        self.assertEqual(profile["heap_va_max"], 0xFFFFFFC000000000)
        self.assertEqual(profile["sym_selinux_state"], 0xFFFFFFC0829AEF18)
        self.assertEqual(summary["extra_symbols"]["init_task"],
                         0xFFFFFFC08270DA40)
        up.validate_profile(profile)
        # JSON round-trip through the dump form.
        text = up.dump_profile(profile)
        loaded = json.loads(text)
        up.validate_profile(loaded)
        self.assertEqual(loaded["sym_selinux_state"], "0xffffffc0829aef18")
        self.assertEqual(loaded["cred_uid_off"], 8)

    def test_verified_flag(self):
        profile, _ = up.build_profile(
            self.btf, self.syms, series="s26", label=LABEL, build=BUILD,
            embedded_release=self.release, verified=True)
        self.assertEqual(profile["verified"], 1)
        loaded = json.loads(up.dump_profile(profile))
        self.assertEqual(loaded["verified"], 1)

    def test_release_validation(self):
        # Omitted --release uses the embedded version.
        profile, _ = up.build_profile(
            self.btf, self.syms, series="s26", label=LABEL, build=BUILD,
            embedded_release=self.release)
        self.assertEqual(profile["release"], EXPECTED_RELEASE)

        # Mismatched --release is rejected without --allow-mismatch.
        with self.assertRaisesRegex(up.ProfileError, "release mismatch"):
            up.build_profile(
                self.btf, self.syms, series="s26", label=LABEL, build=BUILD,
                release="6.12.58-android16-6-gdf8d34cadbf7-4k",
                embedded_release=self.release)

        # ... and accepted with --allow-mismatch.
        profile, _ = up.build_profile(
            self.btf, self.syms, series="s26", label=LABEL, build=BUILD,
            release="6.12.58-android16-6-gdf8d34cadbf7-4k",
            embedded_release=self.release, allow_mismatch=True)
        self.assertEqual(profile["release"],
                         "6.12.58-android16-6-gdf8d34cadbf7-4k")

        # A kernel without an embedded version string fails.
        with self.assertRaises(up.ProfileError):
            up.build_profile(
                self.btf, self.syms, series="s26", label=LABEL, build=BUILD,
                embedded_release=None)

    def test_checked_in_profile_matches_kernel(self):
        data = json.loads(PROFILE_JSON.read_text(encoding="utf-8"))
        up.validate_profile(data)
        self.assertEqual(data["release"], EXPECTED_RELEASE)
        self.assertEqual(data["verified"], 0)
        self.assertEqual(data["label"], LABEL)
        self.assertEqual(data["arch"], "arm64")
        self.assertEqual(data["sym_selinux_state"], "0xffffffc0829aef18")
        self.assertEqual(data["sym_anon_pipe_buf_ops"], "0xffffffc0813cbb48")
        self.assertEqual(data["sym_sock_ofree"], "0xffffffc0810ca340")
        self.assertEqual(data["sym_module_notify_list"],
                         "0xffffffc0827a76e8")
        self.assertEqual(data["sym_tracepoint_sys_exit"],
                         "0xffffffc0828bccc0")
        self.assertEqual(data["module_notify_head_off"], 64)
        self.assertEqual(data["selinux_enforcing_off"], 0)
        profile, _ = up.build_profile(
            self.btf, self.syms, series="s26", label=LABEL, build=BUILD,
            embedded_release=self.release)
        self.assertEqual(data, json.loads(up.dump_profile(profile)))
        self.assertEqual(PROFILE_JSON.read_text(encoding="utf-8"),
                         up.dump_profile(profile))

    def test_boot_image_is_parsed(self):
        if not BOOT_IMG.is_file():
            self.skipTest("boot image not present")
        kernel, meta = up.load_kernel(BOOT_IMG)
        self.assertEqual(meta["source"], "android-boot")
        self.assertEqual(meta["boot_version"], 4)
        self.assertEqual(meta["kernel_offset"], 4096)
        self.assertEqual(meta["kernel_size"], len(self.kernel))
        self.assertEqual(kernel, self.kernel)
        self.assertEqual(up.extract_release(kernel), EXPECTED_RELEASE)

    def test_bad_boot_header_rejected(self):
        bad = bytearray(b"ANDROID!" + b"\x00" * 64)
        bad[40:44] = (2).to_bytes(4, "little")
        with self.assertRaises(up.ProfileError):
            up.parse_boot_image(bytes(bad))

    # ---- CLI ----

    def test_cli_writes_profile_and_matches_checked_in(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "profile.json"
            proc = subprocess.run(
                [sys.executable, str(UAR_PROFILE_TOOL),
                 "--kernel", str(KERNEL), "--kallsyms", str(KALLSYMS),
                 "--series", "s26", "--label", LABEL, "--build", BUILD,
                 "--out", str(out)],
                capture_output=True, text=True, encoding="utf-8",
                errors="replace")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("validation: OK", proc.stdout)
            self.assertEqual(out.read_text(encoding="utf-8"),
                             PROFILE_JSON.read_text(encoding="utf-8"))

    def test_cli_rejects_bad_release_and_boot_img_input(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "profile.json"
            proc = subprocess.run(
                [sys.executable, str(UAR_PROFILE_TOOL),
                 "--kernel", str(KERNEL), "--kallsyms", str(KALLSYMS),
                 "--series", "s26", "--label", LABEL, "--build", BUILD,
                 "--release", "6.12.58-android16-6-gdf8d34cadbf7-4k",
                 "--out", str(out)],
                capture_output=True, text=True, encoding="utf-8",
                errors="replace")
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("release mismatch", proc.stderr)
            self.assertFalse(out.exists())

        if BOOT_IMG.is_file():
            with tempfile.TemporaryDirectory() as td:
                out = Path(td) / "profile.json"
                proc = subprocess.run(
                    [sys.executable, str(UAR_PROFILE_TOOL),
                     "--kernel", str(BOOT_IMG),
                     "--kallsyms", str(KALLSYMS),
                     "--series", "s26", "--label", LABEL, "--build", BUILD,
                     "--out", str(out)],
                    capture_output=True, text=True, encoding="utf-8",
                    errors="replace")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("android boot v4", proc.stdout)
                self.assertEqual(out.read_text(encoding="utf-8"),
                                 PROFILE_JSON.read_text(encoding="utf-8"))

    def test_cli_rejects_missing_symbol(self):
        with tempfile.TemporaryDirectory() as td:
            bad_kallsyms = Path(td) / "kallsyms.txt"
            bad_kallsyms.write_text(
                "\n".join(line for line in self.kallsyms_text.splitlines()
                          if not line.startswith("sock_ofree ")) + "\n",
                encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(UAR_PROFILE_TOOL),
                 "--kernel", str(KERNEL), "--kallsyms", str(bad_kallsyms),
                 "--series", "s26", "--label", LABEL, "--build", BUILD],
                capture_output=True, text=True, encoding="utf-8",
                errors="replace")
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("sock_ofree", proc.stderr)


class ConverterTests(unittest.TestCase):
    def _run_main(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = conv.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_field_order_matches_chain_header(self):
        header = (REPO / "exploit" / "src" / "chains" / "uar" /
                  "uar_profile.h")
        if not header.is_file():
            self.skipTest("uar_profile.h not present")
        text = header.read_text(encoding="utf-8")
        body = text.split("struct cve143204_profile {", 1)[1].split("};", 1)[0]
        body = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
        body = "\n".join(line.split("//", 1)[0] for line in body.splitlines())
        fields = []
        for stmt in body.split(";"):
            stmt = stmt.strip()
            if not stmt:
                continue
            if stmt.startswith("char "):
                name = stmt[5:].split("[", 1)[0].strip()
                fields.append((name, "str"))
            elif stmt.startswith("unsigned long long "):
                fields.append((stmt[len("unsigned long long "):].strip(), "u64"))
            elif stmt.startswith("unsigned int "):
                fields.append((stmt[len("unsigned int "):].strip(), "u32"))
            else:
                self.fail(f"unexpected struct member line: {stmt!r}")
        self.assertEqual(fields, conv.PROFILE_STRUCT_FIELDS)

    def test_generated_inc_matches_checked_in(self):
        generated = conv.generate(REPO)
        self.assertEqual(BUILTIN_INC.read_text(encoding="utf-8"), generated)
        self.assertIn(
            "static const struct cve143204_profile uar_builtin_profiles[] = {",
            generated)
        self.assertIn("static const size_t uar_builtin_profiles_count =",
                      generated)
        self.assertNotIn("struct cve143204_profile {", generated)
        self.assertIn('/* sym_selinux_state */ 0xffffffc0829aef18ULL,',
                      generated)
        self.assertIn('/* verified */ 0,', generated)
        self.assertIn('/* chain */ "",', generated)
        self.assertIn('/* release */ "6.12.69-android16-6-p964381c-'
                      'abogkiS948USQU6ZZKU-4k",', generated)
        fields = [line.split("/*")[1].split("*/")[0].strip()
                  for line in generated.splitlines()
                  if line.strip().startswith("/* ")
                  and "*/" in line
                  and not line.strip().startswith("/* exploit/")]
        # The table may contain several profiles; check the first initializer's
        # field order (each initializer has exactly one comment per struct field).
        fields = fields[:len(conv.PROFILE_STRUCT_FIELDS)]
        self.assertEqual(fields, [f for f, _ in conv.PROFILE_STRUCT_FIELDS])
        self.assertEqual(len(fields), 81)

    def test_check_mode_current_is_clean(self):
        rc, _out, err = self._run_main(["--root", str(REPO), "--check"])
        self.assertEqual(rc, 0, err)
        self.assertIn("up to date", _out)

    def test_check_mode_detects_staleness(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rel_json = Path("exploit/profiles/uar/s26") / PROFILE_JSON.name
            dst_json = root / rel_json
            dst_json.parent.mkdir(parents=True)
            shutil.copyfile(PROFILE_JSON, dst_json)
            # Copy every checked-in profile so the baseline tree matches the
            # checked-in generated table (which covers all series).
            src_profiles = REPO / "exploit" / "profiles" / "uar"
            shutil.copytree(src_profiles, root / "exploit" / "profiles" / "uar",
                            dirs_exist_ok=True)
            dst_inc = root / conv.OUTPUT_REL
            dst_inc.parent.mkdir(parents=True)
            shutil.copyfile(BUILTIN_INC, dst_inc)

            rc, _out, err = self._run_main(["--root", str(root), "--check"])
            self.assertEqual(rc, 0, err)

            # Modify the JSON without regenerating -> stale.
            data = json.loads(dst_json.read_text(encoding="utf-8"))
            data["label"] = "CHANGED LABEL"
            dst_json.write_text(json.dumps(data, indent=4) + "\n",
                                encoding="utf-8")
            rc, _out, err = self._run_main(["--root", str(root), "--check"])
            self.assertNotEqual(rc, 0)
            self.assertIn("stale", err)

            # Regenerating clears the staleness.
            rc, _out, err = self._run_main(["--root", str(root)])
            self.assertEqual(rc, 0, err)
            rc, _out, err = self._run_main(["--root", str(root), "--check"])
            self.assertEqual(rc, 0, err)
            self.assertIn("CHANGED LABEL", dst_inc.read_text(encoding="utf-8"))

            # Editing the .inc by hand is also stale.
            dst_inc.write_text(
                dst_inc.read_text(encoding="utf-8") + "\n/* hand edit */\n",
                encoding="utf-8")
            rc, _out, err = self._run_main(["--root", str(root), "--check"])
            self.assertNotEqual(rc, 0)
            self.assertIn("stale", err)

            # Missing .inc counts as stale.
            dst_inc.unlink()
            rc, _out, err = self._run_main(["--root", str(root), "--check"])
            self.assertNotEqual(rc, 0)
            self.assertIn("missing", err)

    def test_converter_rejects_bad_profiles(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "p.json"
            data = json.loads(PROFILE_JSON.read_text(encoding="utf-8"))
            missing = dict(data)
            del missing["cred_uid_off"]
            p.write_text(json.dumps(missing), encoding="utf-8")
            with self.assertRaisesRegex(conv.ConvertError, "cred_uid_off"):
                conv.load_profile(p)

            bad_chain = dict(data)
            bad_chain["chain"] = "other"
            p.write_text(json.dumps(bad_chain), encoding="utf-8")
            with self.assertRaisesRegex(conv.ConvertError, "chain"):
                conv.load_profile(p)

            bad_format = dict(data)
            bad_format["format"] = 2
            p.write_text(json.dumps(bad_format), encoding="utf-8")
            with self.assertRaisesRegex(conv.ConvertError, "format"):
                conv.load_profile(p)

    def test_converter_requires_at_least_one_profile(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(conv.ConvertError, "no profile"):
                conv.generate(Path(td))

    def test_converter_check_cli(self):
        proc = subprocess.run(
            [sys.executable, str(UAR_TO_C_TOOL), "--check"],
            capture_output=True, text=True, encoding="utf-8", errors="replace")
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()

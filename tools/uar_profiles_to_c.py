#!/usr/bin/env python3
"""Generate exploit/src/chains/uar/uar_builtin_profiles.inc from profile JSON.

Reads every exploit/profiles/uar/*/*.json and emits the built-in profile
table consumed by uar_profile.c. Field order and types follow
struct cve143204_profile from exploit/src/chains/uar/uar_profile.h
(unchanged from upstream CVE-2026-143204-AwesomeHyper/src/profile.h).

Usage:
    uar_profiles_to_c.py            # (re)generate the .inc
    uar_profiles_to_c.py --check    # fail if the checked-in .inc is stale
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

CVE = "CVE-2026-143204"

# (field name, kind) in exact struct cve143204_profile order.
# kinds: "u32", "u64", "str" (char[] field, JSON string).
PROFILE_STRUCT_FIELDS = [
    ("format", "u32"),
    ("cve", "str"),
    ("release", "str"),
    ("arch", "str"),
    ("label", "str"),
    ("verified", "u32"),
    ("page_size", "u32"),
    ("chain", "str"),
    ("slide_align", "u64"),
    ("slide_min", "u64"),
    ("slide_max", "u64"),
    ("sym_anon_pipe_buf_ops", "u64"),
    ("sym_sock_ofree", "u64"),
    ("sym_selinux_state", "u64"),
    ("sym_module_notify_list", "u64"),
    ("sym_tracepoint_sys_exit", "u64"),
    ("heap_va_min", "u64"),
    ("heap_va_max", "u64"),
    ("cred_uid_off", "u32"),
    ("cred_euid_off", "u32"),
    ("cred_securebits_off", "u32"),
    ("cred_cap_effective_off", "u32"),
    ("cred_cap_bset_off", "u32"),
    ("selinux_enforcing_off", "u32"),
    ("sk_omem_alloc_off", "u32"),
    ("tcp_ooo_queue_off", "u32"),
    ("tracepoint_funcs_off", "u32"),
    ("module_notify_head_off", "u32"),
    ("phle_kobj_delta", "u32"),
    ("txopt_size", "u32"),
    ("skb_sk_off", "u32"),
    ("skb_destructor_off", "u32"),
    ("skb_fclone_byte_off", "u32"),
    ("skb_truesize_off", "u32"),
    ("skb_users_off", "u32"),
    ("fclones_skb2_off", "u32"),
    ("fclones_ref_off", "u32"),
    ("binder_pid_off", "u32"),
    ("binder_cred_off", "u32"),
    ("binder_self_off", "u32"),
    ("binder_obj_align", "u32"),
    ("pipe_buffer_size", "u32"),
    ("pipe_buffer_ops_off", "u32"),
    ("sym_user_page_pipe_buf_ops", "u64"),
    ("sym_sock_rmem_free", "u64"),
    ("sym_sock_wfree", "u64"),
    ("sym_sock_def_wakeup", "u64"),
    ("sym_aio_poll_wake", "u64"),
    ("sym_call_usermodehelper_exec_work", "u64"),
    ("leak_use_vmsplice", "u32"),
    ("struct_page_size", "u32"),
    ("vmemmap_start", "u64"),
    ("vmemmap_end", "u64"),
    ("page_offset", "u64"),
    ("sk_rmem_alloc_off", "u32"),
    ("sk_wmem_alloc_off", "u32"),
    ("sk_flags_off", "u32"),
    ("sk_wq_off", "u32"),
    ("sk_write_space_off", "u32"),
    ("skb_refdst_off", "u32"),
    ("skb_nfct_off", "u32"),
    ("skb_active_extensions_off", "u32"),
    ("skb_head_off", "u32"),
    ("socket_wq_head_off", "u32"),
    ("wait_func_off", "u32"),
    ("wait_entry_off", "u32"),
    ("poll_work_sched_back", "u32"),
    ("poll_work_delta", "u32"),
    ("work_func_off", "u32"),
    ("sub_complete_off", "u32"),
    ("sub_path_off", "u32"),
    ("sub_argv_off", "u32"),
    ("sub_envp_off", "u32"),
    ("sub_wait_off", "u32"),
    ("completion_task_list_off", "u32"),
    ("fast_stage_a_map", "u32"),
    ("fast_stage_a_spec", "u32"),
    ("fast_stage_a_attempts", "u32"),
    ("fast_stage_b_spec", "u32"),
    ("fast_stage_c_spec", "u32"),
    ("fast_write_attempts", "u32"),
]

# Matches the char[] field sizes in struct cve143204_profile (including NUL).
STRING_FIELD_LIMITS = {
    "cve": 31,
    "release": 127,
    "arch": 31,
    "label": 95,
    "chain": 31,
}

PROFILES_GLOB = "exploit/profiles/uar/*/*.json"
OUTPUT_REL = "exploit/src/chains/uar/uar_builtin_profiles.inc"


class ConvertError(Exception):
    pass


def _c_string(value: str) -> str:
    out = ['"']
    for ch in value:
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif 0x20 <= o < 0x7F:
            out.append(ch)
        else:
            raise ConvertError(
                f"non-ASCII/control character U+{o:04X} in C string value")
    out.append('"')
    return "".join(out)


def _as_int(key: str, value, bits: int, where: str) -> int:
    if isinstance(value, bool):
        raise ConvertError(f"{where}: {key} must be an integer, not bool")
    if isinstance(value, int):
        num = value
    elif isinstance(value, str):
        try:
            num = int(value, 0)
        except ValueError:
            raise ConvertError(
                f"{where}: {key} has non-numeric value {value!r}") from None
    else:
        raise ConvertError(f"{where}: {key} must be an integer or hex string")
    if num < 0 or num > (1 << bits) - 1:
        raise ConvertError(f"{where}: {key}={num} out of range for u{bits}")
    return num


def load_profile(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConvertError(f"{path}: cannot read JSON: {exc}") from None
    if not isinstance(data, dict):
        raise ConvertError(f"{path}: profile JSON is not an object")
    where = str(path)
    values: dict = {}
    for field, kind in PROFILE_STRUCT_FIELDS:
        if field == "chain":
            # Optional in JSON: empty selects the legacy 6.12 chain.
            value = data.get("chain", "")
        elif field not in data:
            raise ConvertError(f"{where}: missing profile key {field}")
        else:
            value = data[field]
        if kind == "str":
            if not isinstance(value, str):
                raise ConvertError(f"{where}: {field} must be a string")
            if len(value) > STRING_FIELD_LIMITS[field]:
                raise ConvertError(
                    f"{where}: {field} exceeds "
                    f"{STRING_FIELD_LIMITS[field]} characters")
            values[field] = value
        elif kind == "u32":
            values[field] = _as_int(field, value, 32, where)
        else:
            values[field] = _as_int(field, value, 64, where)

    if values["format"] != 1:
        raise ConvertError(f"{where}: unsupported profile format "
                           f"{values['format']}")
    if values["cve"] != CVE:
        raise ConvertError(f"{where}: cve mismatch: {values['cve']!r}")
    if values["arch"] not in ("arm64", "aarch64"):
        raise ConvertError(f"{where}: unsupported arch {values['arch']!r}")
    if not values["release"]:
        raise ConvertError(f"{where}: empty release")
    if not values["label"]:
        raise ConvertError(f"{where}: empty label")
    if values["chain"] and values["chain"] not in (
            "txopt-sock-ofree", "umh-61821"):
        raise ConvertError(f"{where}: unsupported chain {values['chain']!r}")
    return values


def render_inc(profiles: list[tuple[str, dict]]) -> str:
    lines = []
    lines.append("/*")
    lines.append(" * Auto-generated by tools/uar_profiles_to_c.py -- do not edit.")
    lines.append(" * Inputs:")
    for rel, _values in profiles:
        lines.append(f" *   {rel}")
    lines.append(" * Struct: struct cve143204_profile (uar_profile.h)")
    lines.append(" */")
    lines.append("")
    lines.append("static const struct cve143204_profile uar_builtin_profiles[] = {")
    for rel, values in profiles:
        lines.append(f"    {{ /* {rel} */")
        for field, kind in PROFILE_STRUCT_FIELDS:
            value = values[field]
            if kind == "str":
                lit = _c_string(value)
            elif kind == "u64":
                lit = f"0x{value:x}ULL"
            else:
                lit = str(value)
            lines.append(f"        /* {field} */ {lit},")
        lines.append("    },")
    lines.append("};")
    lines.append("static const size_t uar_builtin_profiles_count = "
                 "sizeof(uar_builtin_profiles) / sizeof(uar_builtin_profiles[0]);")
    lines.append("")
    return "\n".join(lines)


def generate(root: Path) -> str:
    profiles_dir = root / "exploit" / "profiles" / "uar"
    paths = sorted(profiles_dir.glob("*/*.json"))
    if not paths:
        raise ConvertError(
            f"no profile JSON found matching {profiles_dir}/*/*.json")
    profiles = []
    for path in paths:
        rel = path.relative_to(root).as_posix()
        profiles.append((rel, load_profile(path)))
    return render_inc(profiles)


def main(argv: list[str] | None = None) -> int:
    default_root = Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(
        description="Generate uar_builtin_profiles.inc from UAR profile JSON.")
    ap.add_argument("--root", default=str(default_root),
                    help="GhostSam repo root (default: parent of tools/)")
    ap.add_argument("--check", action="store_true",
                    help="verify the checked-in .inc is up to date; "
                         "exit non-zero if stale")
    args = ap.parse_args(argv)

    root = Path(args.root).resolve()
    out_path = root / OUTPUT_REL
    try:
        generated = generate(root)
    except ConvertError as exc:
        print(f"uar_profiles_to_c: error: {exc}", file=sys.stderr)
        return 1

    if args.check:
        try:
            current = out_path.read_text(encoding="utf-8")
        except OSError:
            print(f"uar_profiles_to_c: stale: {out_path} is missing; "
                  "run tools/uar_profiles_to_c.py", file=sys.stderr)
            return 1
        if current != generated:
            cur_lines = current.splitlines()
            gen_lines = generated.splitlines()
            diff_at = next(
                (i for i in range(max(len(cur_lines), len(gen_lines)))
                 if (cur_lines[i] if i < len(cur_lines) else None) !=
                    (gen_lines[i] if i < len(gen_lines) else None)), None)
            print(f"uar_profiles_to_c: stale: {out_path} does not match "
                  f"profile JSON (first differing line "
                  f"{diff_at + 1 if diff_at is not None else '?'}); "
                  "run tools/uar_profiles_to_c.py", file=sys.stderr)
            return 1
        print(f"uar_profiles_to_c: up to date: {out_path}")
        return 0

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(generated, encoding="utf-8", newline="\n")
    n = generated.count("    { /* ")
    print(f"uar_profiles_to_c: wrote {out_path} ({n} profile(s), "
          f"{len(PROFILE_STRUCT_FIELDS)} fields each)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

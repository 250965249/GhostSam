#!/usr/bin/env python3
"""Decide whether a scheduled GhostSam run should build and publish.

The previous gate skipped every scheduled run once *any* `auto-YYYYMMDD` tag
existed on the UTC date. Because the first cron fires around 00:30-01:15 UTC and
the producers usually refresh later in the day, catch-up runs never picked up a
fresh producer build on the same day. Worse, a quiet rebuild of unchanged
binaries would republish the exact same payloads.

This gate compares payload identity (producer sidecar sha256) against the last
published `auto-*` release instead of calendar dates:

  * non-schedule triggers always build;
  * if any producer payload sha256 differs from the last published lock, build;
  * if the payloads are unchanged but the last release is older than
    --max-age-hours (default 20h), build so a daily release still goes out;
  * if every producer sha256 matches a release published within max-age-hours,
    skip without burning a full APK build;
  * on any lookup failure (missing sidecar, API error), build conservatively.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gen_payload_versions import VARIANTS  # noqa: E402


def gh_api(path: str) -> dict:
    out = subprocess.check_output(
        ["gh", "api", path],
        timeout=45,
    )
    return json.loads(out.decode("utf-8"))


def gh_api_bytes(path: str) -> bytes:
    return subprocess.check_output(
        ["gh", "api", "-H", "Accept: application/octet-stream", path],
        timeout=60,
    )


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def producer_digests(api=gh_api, download=gh_api_bytes) -> dict[str, str]:
    digests: dict[str, str] = {}
    for variant, spec in VARIANTS.items():
        release = api(f"repos/{spec['source']}/releases/tags/{spec['release_tag']}")
        asset_name = f"{spec['file']}.version"
        # default publishes ksud-default-aarch64.version while the payload file is `ksud`
        if variant == "default":
            asset_name = "ksud-default-aarch64.version"
        else:
            asset_name = f"{spec['file']}-aarch64.version"
        matches = [a for a in release.get("assets", []) if a.get("name") == asset_name]
        if len(matches) != 1:
            raise RuntimeError(f"{variant}: expected one {asset_name} asset in {spec['source']}, got {len(matches)}")
        raw = download(f"repos/{spec['source']}/releases/assets/{matches[0]['id']}").decode("utf-8", errors="replace")
        fields = {}
        for line in raw.splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                fields[k.strip()] = v.strip()
        sha = fields.get("sha256", "")
        if len(sha) != 64:
            raise RuntimeError(f"{variant}: sidecar {asset_name} has no valid sha256")
        digests[variant] = sha
    return digests


def last_release(repository: str, api=gh_api, download=gh_api_bytes) -> tuple[dict, str | None]:
    releases = api(f"repos/{repository}/releases?per_page=40")
    autos = [r for r in releases if not r.get("draft") and str(r.get("tag_name", "")).startswith("auto-")]
    if not autos:
        return {}, None
    autos.sort(key=lambda r: r.get("published_at") or r.get("created_at") or "", reverse=True)
    latest = autos[0]
    locks = [a for a in latest.get("assets", []) if a.get("name") == "payloads.lock.json"]
    if len(locks) != 1:
        return latest, None
    lock = json.loads(download(f"repos/{repository}/releases/assets/{locks[0]['id']}").decode("utf-8"))
    return latest, lock


def decide(
    event_name: str,
    repository: str,
    max_age_hours: float = 20.0,
    now: datetime | None = None,
    api=gh_api,
    download=gh_api_bytes,
) -> tuple[bool, str]:
    now = now or datetime.now(timezone.utc)
    if event_name != "schedule":
        return True, f"{event_name} trigger - building"

    try:
        latest, lock = last_release(repository, api=api, download=download)
    except Exception as exc:  # noqa: BLE001
        return True, f"could not read previous release ({exc}) - building conservatively"

    if not lock or not latest.get("published_at"):
        return True, "no previous auto release lock found - building"

    published_at = parse_time(latest["published_at"])
    age_hours = (now - published_at).total_seconds() / 3600.0

    try:
        current = producer_digests(api=api, download=download)
    except Exception as exc:  # noqa: BLE001
        return True, f"could not read producer sidecars ({exc}) - building conservatively"

    old_variants = lock.get("variants") or {}
    changed: list[str] = []
    missing: list[str] = []
    for variant, sha in current.items():
        old_sha = (old_variants.get(variant) or {}).get("sha256")
        if not old_sha:
            missing.append(variant)
        elif old_sha != sha:
            changed.append(variant)

    if changed:
        return True, f"producer payload changed for {', '.join(sorted(changed))} - building"
    if missing:
        return True, f"previous lock lacks entries for {', '.join(sorted(missing))} - building"
    if age_hours >= max_age_hours:
        return True, f"payloads unchanged but last release ({latest['tag_name']}) is {age_hours:.1f}h old (>= {max_age_hours:g}h) - building daily release"
    return False, f"all producer payloads already shipped in {latest['tag_name']} ({age_hours:.1f}h ago) - skipping"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY", "250965249/GhostSam"))
    ap.add_argument("--event-name", default=os.environ.get("GITHUB_EVENT_NAME", "schedule"))
    ap.add_argument("--max-age-hours", type=float, default=20.0)
    ap.add_argument("--github-output", type=Path, default=None)
    args = ap.parse_args(argv)

    run, reason = decide(args.event_name, args.repository, args.max_age_hours)
    level = "notice" if run else "notice"
    print(f"::{level}::{reason}")
    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as fh:
            fh.write(f"run={'true' if run else 'false'}\n")
    else:
        print(f"run={'true' if run else 'false'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

#!/usr/bin/env python3
"""Decide whether a scheduled GhostSam run should build and publish.

GitHub's scheduler can drop a cron slot outright or delay it by hours (e.g. the
2026-12-29T01:00Z slot fired at 03:32:52Z). A sliding age window such as "20h
since the last release" then skips the delayed run whenever an earlier build
from the previous UTC day is still young, leaving that UTC day with no release.

This gate combines a per-UTC-day guarantee with payload identity checks:

  * non-schedule triggers always build;
  * if no non-draft `auto-<today UTC>-*` release exists yet today, build;
  * once today's release exists, build only if any producer payload sha256
    differs from the last published `auto-*` lock (so same-day producer
    refreshes are still picked up without republishing identical payloads);
  * on any lookup failure (missing lock, missing sidecar, API error), build
    conservatively.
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


def has_today_release(repository: str, today_utc: str, api=gh_api) -> bool:
    releases = api(f"repos/{repository}/releases?per_page=40")
    prefix = f"auto-{today_utc}-"
    return any(
        not r.get("draft") and str(r.get("tag_name", "")).startswith(prefix)
        for r in releases
    )


def decide(
    event_name: str,
    repository: str,
    now: datetime | None = None,
    api=gh_api,
    download=gh_api_bytes,
) -> tuple[bool, str]:
    now = now or datetime.now(timezone.utc)
    if event_name != "schedule":
        return True, f"{event_name} trigger - building"

    today_utc = now.strftime("%Y%m%d")
    try:
        if not has_today_release(repository, today_utc, api=api):
            return True, f"no release published on {today_utc} (UTC) yet - building daily release"
    except Exception as exc:  # noqa: BLE001
        return True, f"could not check today's releases ({exc}) - building conservatively"

    try:
        latest, lock = last_release(repository, api=api, download=download)
    except Exception as exc:  # noqa: BLE001
        return True, f"could not read previous release ({exc}) - building conservatively"

    if not lock or not latest.get("published_at"):
        return True, "no previous auto release lock found - building"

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
    return False, f"release for {today_utc} already published and all producer payloads match {latest['tag_name']} - skipping"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY", "250965249/GhostSam"))
    ap.add_argument("--event-name", default=os.environ.get("GITHUB_EVENT_NAME", "schedule"))
    ap.add_argument("--github-output", type=Path, default=None)
    args = ap.parse_args(argv)

    run, reason = decide(args.event_name, args.repository)
    print(f"::notice::{reason}")
    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as fh:
            fh.write(f"run={'true' if run else 'false'}\n")
    else:
        print(f"run={'true' if run else 'false'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

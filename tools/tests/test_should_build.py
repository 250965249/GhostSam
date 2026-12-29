from __future__ import annotations

import json
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gen_payload_versions import VARIANTS
from render_release_notes import sync_cell
from should_build import decide


class ShouldBuildTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 28, 6, 0, 0, tzinfo=timezone.utc)
        self.sha = {v: f"{i:064x}" for i, v in enumerate(VARIANTS, start=1)}
        self.prev_digests = dict(self.sha)
        self.published_at = (self.now - timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.tags = ["latest-auto", "auto-20261228-0057", "auto-draft"]

    def api(self, path: str):
        if "/releases?per_page=" in path:
            return [
                {
                    "tag_name": self.tags[0],
                    "draft": False,
                    "published_at": self.published_at,
                    "assets": [],
                },
                {
                    "tag_name": self.tags[1],
                    "draft": False,
                    "published_at": self.published_at,
                    "assets": [{"id": 1, "name": "payloads.lock.json"}],
                },
                {
                    "tag_name": "auto-draft",
                    "draft": True,
                    "published_at": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "assets": [{"id": 2, "name": "payloads.lock.json"}],
                },
            ]
        if "/releases/tags/" in path:
            for v, spec in VARIANTS.items():
                if path.endswith(f"/{spec['source']}/releases/tags/{spec['release_tag']}"):
                    asset_name = "ksud-default-aarch64.version" if v == "default" else f"{spec['file']}-aarch64.version"
                    return {"assets": [{"id": 100 + list(VARIANTS).index(v), "name": asset_name}]}
        raise AssertionError(f"unexpected api path {path}")

    def download(self, path: str) -> bytes:
        if path.endswith("/releases/assets/1"):
            return json.dumps({"variants": {v: {"sha256": s} for v, s in self.prev_digests.items()}}).encode()
        if path.startswith("repos/"):
            for idx, (v, _) in enumerate(VARIANTS.items()):
                if path.endswith(f"/assets/{100 + idx}"):
                    return f"sha256={self.sha[v]}\n".encode()
        raise AssertionError(f"unexpected download path {path}")

    def run_decide(self, event="schedule"):
        return decide(event, "250965249/GhostSam", now=self.now, api=self.api, download=self.download)

    def test_manual_trigger_always_builds(self):
        run, _ = self.run_decide("workflow_dispatch")
        self.assertTrue(run)

    def test_yesterday_release_13h_ago_still_builds_today(self):
        # Reproduces 2026-12-29T03:32:52Z: last release auto-20261228-1404 was 13.5h ago (< 20h).
        self.tags[1] = "auto-20261228-1404"
        self.published_at = "2026-12-28T14:05:14Z"
        self.now = datetime(2026, 12, 29, 3, 32, 52, tzinfo=timezone.utc)
        run, reason = self.run_decide("schedule")
        self.assertTrue(run, reason)
        self.assertIn("20261229", reason)

    def test_today_release_with_unchanged_payloads_is_skipped(self):
        self.tags[1] = "auto-20261229-0120"
        self.published_at = "2026-12-29T01:20:00Z"
        self.now = datetime(2026, 12, 29, 5, 30, 0, tzinfo=timezone.utc)
        run, reason = self.run_decide("schedule")
        self.assertFalse(run, reason)
        self.assertIn("20261229", reason)

    def test_draft_release_today_does_not_count(self):
        self.tags[2] = "auto-20261229-0100"
        self.now = datetime(2026, 12, 29, 3, 0, 0, tzinfo=timezone.utc)
        run, reason = self.run_decide("schedule")
        self.assertTrue(run, reason)

    def test_changed_producer_payload_builds_on_same_utc_day(self):
        self.now = datetime(2026, 12, 28, 8, 0, 0, tzinfo=timezone.utc)
        self.published_at = "2026-12-28T00:57:46Z"
        self.sha["next"] = "f" * 64
        run, reason = self.run_decide("schedule")
        self.assertTrue(run)
        self.assertIn("next", reason)

    def test_changed_producer_payload_builds_even_after_today_release(self):
        self.tags[1] = "auto-20261229-0120"
        self.published_at = "2026-12-29T01:20:00Z"
        self.now = datetime(2026, 12, 29, 9, 0, 0, tzinfo=timezone.utc)
        self.sha["default"] = "e" * 64
        run, reason = self.run_decide("schedule")
        self.assertTrue(run)
        self.assertIn("default", reason)

    def test_api_failure_builds_conservatively(self):
        def broken(path):
            raise RuntimeError("503")
        run, _ = decide("schedule", "250965249/GhostSam", now=self.now, api=broken, download=self.download)
        self.assertTrue(run)

    def test_release_notes_flag_stalled_payload_despite_behind_zero(self):
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
        entry = {
            "behind_upstream": 0,
            "built_at": "2026-12-24T22:34:15Z",
            "source": "250965249/KernelSU-Next",
        }
        cell = sync_cell(entry, now=now)
        self.assertIn("官方 dev 已同步", cell)
        self.assertIn("已超 48h 未刷新", cell)
        fresh = sync_cell({**entry, "built_at": "2026-12-28T06:13:16Z"}, now=now)
        self.assertNotIn("未刷新", fresh)


if __name__ == "__main__":
    unittest.main()

"""Exercise the public offline replay entry point on paired synthetic controls."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "telemetry-controls"
BEHAVIOR = ("correlation", "ad_probe_then_login", ("web-01", "auth-02"))
MARKER = ("atomic", "web_artex_enrich_user_agent", ("web-01",))
CONTEXT = [
    ("atomic", "ad_web_probe", ("web-01",)),
    ("atomic", "ad_auth_success", ("auth-02",)),
]


class TelemetryControlsTest(unittest.TestCase):
    def test_replay_telemetry_controls(self):
        cases = {
            "marker-present": [MARKER, BEHAVIOR],
            "generic-header": [BEHAVIOR],
            "header-absent": [BEHAVIOR],
            "session-unmapped": [],
        }
        for case, additional in cases.items():
            with self.subTest(case=case):
                replay = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "artex_defense.engine",
                        str(FIXTURES / f"{case}.jsonl"),
                        "--root",
                        str(ROOT),
                    ],
                    cwd=ROOT / "src",
                    capture_output=True,
                    text=True,
                    check=True,
                )
                alerts = [json.loads(line) for line in replay.stdout.splitlines()]
                observed = [(a["kind"], a["rule"], tuple(a["events"])) for a in alerts]
                self.assertCountEqual(observed, CONTEXT + additional)

    def test_fixture_controls_change_only_the_intended_field(self):
        def rows(case):
            return [
                json.loads(line)
                for line in (FIXTURES / f"{case}.jsonl").read_text().splitlines()
            ]

        present, auth = rows("marker-present")
        absent = {k: v for k, v in present.items() if k != "cs-user-agent"}
        self.assertEqual(present["cs-user-agent"], "artex-enrich/1.0")
        self.assertEqual(
            rows("generic-header"), [absent | {"cs-user-agent": "Mozilla/5.0"}, auth]
        )
        self.assertEqual(rows("header-absent"), [absent, auth])
        self.assertEqual(absent["SessionId"], auth["SessionId"])
        self.assertEqual(
            rows("session-unmapped"),
            [{k: v for k, v in absent.items() if k != "SessionId"}, auth],
        )

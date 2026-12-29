import json
import tempfile
import unittest
from pathlib import Path

from soc_forge import Event, load_events, score_events

SAMPLE = Path(__file__).resolve().parent.parent / "sample_events.json"


def login(time, outcome, user="alex"):
    return Event(f"2026-08-30T{time}:00Z", "auth", "login", user=user, outcome=outcome)


class LoginSequenceTests(unittest.TestCase):
    REASON = "failed logins followed by success for alex"

    def test_failure_then_success_is_flagged(self):
        report = score_events([login("09:00", "failure"), login("09:01", "success")])
        self.assertIn(self.REASON, report["reasons"])
        self.assertEqual(report["score"], 25)

    def test_success_then_failure_is_not_flagged(self):
        report = score_events([login("09:00", "success"), login("17:00", "failure")])
        self.assertEqual(report["reasons"], [])
        self.assertEqual(report["score"], 0)

    def test_another_users_success_does_not_count(self):
        report = score_events([login("09:00", "failure"), login("09:01", "success", user="sam")])
        self.assertEqual(report["reasons"], [])

    def test_sequence_is_scored_once_per_user(self):
        events = [
            login("09:00", "failure"), login("09:01", "success"),
            login("10:00", "failure"), login("10:01", "success"),
        ]
        self.assertEqual(score_events(events)["score"], 25)

    def test_three_failures_without_success(self):
        report = score_events([login(f"09:0{i}", "failure") for i in range(3)])
        self.assertEqual(report["reasons"], ["3 failed logins for alex"])
        self.assertEqual(report["score"], 15)


class ReportTests(unittest.TestCase):
    def test_load_events_sorts_by_timestamp(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events.json"
            path.write_text(json.dumps([
                {"timestamp": "2026-08-30T10:00:00Z", "action": "second"},
                {"timestamp": "2026-08-30T09:00:00Z", "action": "first"},
            ]), encoding="utf-8")
            self.assertEqual([e.action for e in load_events(str(path))], ["first", "second"])

    def test_sample_incident_is_high_severity(self):
        report = score_events(load_events(str(SAMPLE)))
        self.assertEqual(report["severity"], "high")
        self.assertEqual(report["event_count"], 7)
        self.assertIn("failed logins followed by success for alex", report["reasons"])
        self.assertIn("activity spans 3 hosts", report["reasons"])


if __name__ == "__main__":
    unittest.main()

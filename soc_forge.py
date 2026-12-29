from __future__ import annotations

import argparse
import json
from collections import defaultdict
from dataclasses import dataclass, asdict
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List


@dataclass
class Event:
    timestamp: str
    source: str
    action: str
    user: str = ""
    host: str = ""
    ip: str = ""
    outcome: str = ""
    detail: str = ""


def load_events(path: str) -> List[Event]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    events = []
    for item in raw:
        events.append(Event(
            timestamp=item.get("timestamp", ""),
            source=item.get("source", "unknown"),
            action=item.get("action", "unknown"),
            user=item.get("user", ""),
            host=item.get("host", ""),
            ip=item.get("ip", ""),
            outcome=item.get("outcome", ""),
            detail=item.get("detail", ""),
        ))
    return sorted(events, key=lambda event: event.timestamp)


def score_events(events: List[Event]) -> Dict[str, Any]:
    score = 0
    reasons: List[str] = []
    failed_by_user = defaultdict(int)
    success_after_failure = set()
    hosts = set()

    for event in events:
        if event.host:
            hosts.add(event.host)
        action = event.action.lower()
        outcome = event.outcome.lower()
        detail = event.detail.lower()

        if "login" in action and outcome == "failure" and event.user:
            failed_by_user[event.user] += 1
        if "login" in action and outcome == "success" and event.user:
            # Events are in time order, so any failure counted so far came first.
            if failed_by_user.get(event.user):
                success_after_failure.add(event.user)
        if "privilege" in action or "admin" in action:
            score += 20
            reasons.append(f"privileged activity: {event.action}")
        if any(term in detail for term in ("tunnel", "encoded", "unusual dns", "new country")):
            score += 15
            reasons.append(f"suspicious context: {event.detail}")

    for user, failures in failed_by_user.items():
        if failures >= 3:
            score += 15
            reasons.append(f"{failures} failed logins for {user}")
        if user in success_after_failure:
            score += 25
            reasons.append(f"failed logins followed by success for {user}")

    if len(hosts) >= 3:
        score += 10
        reasons.append(f"activity spans {len(hosts)} hosts")

    severity = "low"
    if score >= 60:
        severity = "high"
    elif score >= 30:
        severity = "medium"

    return {
        "score": min(score, 100),
        "severity": severity,
        "reasons": sorted(set(reasons)),
        "event_count": len(events),
        "hosts": sorted(hosts),
        "timeline": [asdict(event) for event in events],
    }


class ForgeHandler(BaseHTTPRequestHandler):
    report: Dict[str, Any] = {}

    def do_GET(self):
        if self.path == "/api/report":
            body = json.dumps(self.report, indent=2).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path in ("/", "/index.html"):
            body = Path("web/index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_error(404)

    def log_message(self, format, *args):
        return


def main() -> None:
    parser = argparse.ArgumentParser(description="Correlate defensive security events into an incident timeline.")
    parser.add_argument("--events", default="sample_events.json")
    parser.add_argument("--serve", action="store_true")
    args = parser.parse_args()

    report = score_events(load_events(args.events))
    if not args.serve:
        print(json.dumps(report, indent=2))
        return

    ForgeHandler.report = report
    server = HTTPServer(("127.0.0.1", 8080), ForgeHandler)
    print("SOC Forge listening on http://127.0.0.1:8080")
    server.serve_forever()


if __name__ == "__main__":
    main()

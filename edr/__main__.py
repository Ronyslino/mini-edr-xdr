"""CLI: python -m edr [--live]"""
import argparse
from .engine import Engine, correlate
from .telemetry import scenario, live_linux

ap = argparse.ArgumentParser(description="mini-edr-xdr detection run")
ap.add_argument("--live", action="store_true", help="scan this Linux host's running processes instead of the demo scenario")
a = ap.parse_args()
events = live_linux() if a.live else scenario()
eng = Engine()
alerts = eng.run(events)
print(f"events analysed: {eng.events}   alerts: {len(alerts)}")
for x in alerts:
    print(f"  [{x.severity.upper():8}] {x.rule_id:8} {x.mitre:10} {x.host:12} {x.name}")
for inc in correlate(alerts):
    print(f"{inc.id}  host={inc.host}  score={inc.score}  severity={inc.severity}  sources={','.join(inc.sources)}  alerts={len(inc.alerts)}")

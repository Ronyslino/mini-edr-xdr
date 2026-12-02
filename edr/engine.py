"""Rule engine (per-event detections + threshold rules) and XDR correlation into incidents."""
from __future__ import annotations
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
import yaml

SEV_SCORE = {"low": 10, "medium": 25, "high": 50, "critical": 80}


@dataclass
class Alert:
    rule_id: str
    name: str
    severity: str
    mitre: str
    source: str
    host: str
    user: str
    ts: float
    detail: str
    count: int = 1
    origin: str = ""  # host the activity came from (e.g. source of a logon attempt)


@dataclass
class Incident:
    id: str
    host: str
    alerts: list = field(default_factory=list)

    @property
    def sources(self):
        return sorted({a.source for a in self.alerts})

    @property
    def score(self) -> int:
        base = sum(SEV_SCORE[a.severity] for a in self.alerts)
        bonus = 1 + 0.25 * (len(self.sources) - 1)  # multi-source evidence raises confidence
        return min(100, int(base * bonus / 2))

    @property
    def severity(self) -> str:
        s = self.score
        return "critical" if s >= 80 else "high" if s >= 55 else "medium" if s >= 30 else "low"

    @property
    def tactics(self):
        return sorted({a.mitre for a in self.alerts})

    @property
    def first(self):
        return min(a.ts for a in self.alerts)

    @property
    def last(self):
        return max(a.ts for a in self.alerts)


def load_rules(path: str | Path | None = None) -> list[dict]:
    path = Path(path or Path(__file__).with_name("rules.yaml"))
    rules = yaml.safe_load(path.read_text())
    for r in rules:
        r["_conds"] = [_compile(k, v) for k, v in r["match"].items()]
    return rules


def _compile(key: str, val):
    fld, _, mod = key.partition("|")
    if mod == "re":
        rx = re.compile(val)
        return fld, lambda x: x is not None and bool(rx.search(str(x)))
    if mod == "endswith":
        return fld, lambda x: x is not None and str(x).lower().endswith(str(val).lower())
    if mod == "startswith":
        return fld, lambda x: x is not None and str(x).lower().startswith(str(val).lower())
    if mod == "contains":
        return fld, lambda x: x is not None and str(val).lower() in str(x).lower()
    if mod == "in":
        return fld, lambda x: x in val
    return fld, lambda x: x == val


def _matches(rule, ev) -> bool:
    return all(test(ev.get(fld)) for fld, test in rule["_conds"])


class Engine:
    def __init__(self, rules=None):
        self.rules = rules or load_rules()
        self._windows = defaultdict(deque)   # (rule, key) -> timestamps
        self._fired = set()                  # (rule, key) threshold already raised
        self.alerts: list[Alert] = []
        self.events = 0

    def process(self, ev: dict) -> list[Alert]:
        self.events += 1
        out = []
        for r in self.rules:
            if not _matches(r, ev):
                continue
            th = r.get("threshold")
            if not th:
                out.append(self._alert(r, ev, ev.get("cmdline") or ev.get("key") or ev.get("dst_host") or ""))
                continue
            key = (r["id"], ev.get(th.get("by", "host")))
            win = self._windows[key]
            win.append(ev["ts"])
            while win and ev["ts"] - win[0] > th["within"]:
                win.popleft()
            if len(win) >= th["count"] and key not in self._fired:
                self._fired.add(key)
                out.append(self._alert(r, ev, f"{len(win)} matching events in {th['within']}s", count=len(win)))
        self.alerts.extend(out)
        return out

    def _alert(self, r, ev, detail, count=1) -> Alert:
        return Alert(r["id"], r["name"], r["severity"], r["mitre"], r["source"], ev.get("host", "?"),
                     ev.get("user", "?"), ev["ts"], str(detail)[:200], count,
                     ev.get("src_host") or ev.get("host", "?"))

    def run(self, events) -> list[Alert]:
        for ev in sorted(events, key=lambda e: e["ts"]):
            self.process(ev)
        return self.alerts


def correlate(alerts: list[Alert], window: float = 3600) -> list[Incident]:
    """XDR step: group alerts on the same host (or the user's host) that happen close in time."""
    user_host = {}
    for a in alerts:
        if a.source == "endpoint" and a.user not in ("?", "SYSTEM"):
            user_host.setdefault(a.user, a.host)
    incidents: list[Incident] = []
    open_by_host: dict[str, Incident] = {}
    for a in sorted(alerts, key=lambda x: x.ts):
        host = a.origin or (a.host if a.host != "?" else user_host.get(a.user, "?"))
        inc = open_by_host.get(host)
        if inc and a.ts - inc.last <= window:
            inc.alerts.append(a)
        else:
            inc = Incident(f"INC-{len(incidents) + 1:03d}", host, [a])
            incidents.append(inc)
            open_by_host[host] = inc
    return sorted(incidents, key=lambda i: -i.score)

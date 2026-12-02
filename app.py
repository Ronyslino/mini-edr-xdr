"""Web console for mini-edr-xdr.  Run: python app.py  ->  http://127.0.0.1:5000"""
import os
from collections import Counter
from datetime import datetime, timezone
from flask import Flask, render_template, abort
from edr.engine import Engine, correlate
from edr.telemetry import scenario, live_linux

app = Flask(__name__)
app.jinja_env.filters["t"] = lambda ts: datetime.fromtimestamp(ts, timezone.utc).strftime("%H:%M:%S")


def analyse(events):
    eng = Engine()
    alerts = eng.run(events)
    return eng, alerts, correlate(alerts)


@app.route("/")
def overview():
    events = scenario()
    eng, alerts, incidents = analyse(events)
    hosts = sorted({e["host"] for e in events})
    by_host = Counter(a.host if a.source != "identity" else a.origin for a in alerts)
    by_src = Counter(e["source"] for e in events)
    tech = Counter(a.mitre for a in alerts)
    return render_template("overview.html", eng=eng, alerts=alerts, incidents=incidents, hosts=hosts,
                           by_host=by_host, by_src=by_src, tech=tech, page="overview")


@app.route("/alerts")
def alerts_page():
    eng, alerts, _ = analyse(scenario())
    return render_template("alerts.html", alerts=alerts, page="alerts")


@app.route("/incident/<iid>")
def incident(iid):
    _, _, incidents = analyse(scenario())
    inc = next((i for i in incidents if i.id == iid), None) or abort(404)
    return render_template("incident.html", inc=inc, page="overview")


@app.route("/live")
def live():
    events = live_linux()
    eng, alerts, incidents = analyse(events)
    return render_template("live.html", events=events[:200], total=len(events), alerts=alerts, page="live")


@app.route("/rules")
def rules():
    return render_template("rules.html", rules=Engine().rules, page="rules")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))

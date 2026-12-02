# mini-edr-xdr — an educational EDR/XDR detection engine

![tests](https://github.com/Ronyslino/mini-edr-xdr/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.11%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

A small, readable implementation of how **Endpoint Detection & Response** and **Extended Detection & Response** work:
telemetry from endpoints, network and identity is matched against detection rules, alerts are mapped to
**MITRE ATT&CK**, and related alerts from different sources are **correlated into one incident** with a risk score.

> Built for learning and demonstration. It is not a replacement for a commercial EDR and does not block anything.

![Overview](docs/screenshots/overview.png)

## Features

- **Rule engine** in YAML (`edr/rules.yaml`): field modifiers (`endswith`, `contains`, `re`, `in`) and **threshold rules**
  (e.g. 20 file renames to `.locked` in 60 s by the same host).
- **11 detections** mapped to ATT&CK: Office spawning a shell, encoded PowerShell, LSASS dumping, Run-key persistence,
  shadow-copy deletion, ransomware renames, C2 beaconing, SMB lateral movement, brute force, Linux reverse shell, binaries in `/tmp`.
- **XDR correlation**: alerts on the same host within one hour become one incident; evidence from several sources raises the score.
- **Live mode**: read-only snapshot of the processes running on a Linux host (`/proc`), checked with the same rules.
- **Web console** (Flask) and **CLI**.

## Architecture

```mermaid
flowchart LR
  A[Endpoint events] --> E[Rule engine<br/>per-event + threshold]
  B[Network events] --> E
  C[Identity events] --> E
  E --> AL[Alerts + ATT&CK]
  AL --> X[XDR correlation<br/>host + time window]
  X --> I[Incidents + risk score]
  I --> UI[Web console / CLI]
```

## Quick start

```bash
git clone https://github.com/Ronyslino/mini-edr-xdr.git
cd mini-edr-xdr
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py            # open http://127.0.0.1:5000
```

CLI:

```bash
python -m edr            # demo scenario
python -m edr --live     # scan the processes running on this Linux machine
pytest -q                # run the tests
```

## Try it

1. Open **Overview**: 613 events are analysed and the intrusion on `WS-FIN-02` is found.
2. Click **INC-001** to see the attack timeline from the phishing document to the ransomware.
3. Open **Alerts** for every rule hit with its evidence.
4. Open **Scan this host** to check the real processes on your Linux machine.
   To see a live detection, run `cp /bin/sleep /tmp/sleep && /tmp/sleep 300 &` and reload: rule **LNX-002** fires.
5. Add your own rule to `edr/rules.yaml`, restart and watch it appear in **Rules**.

## Expected results (demo scenario)

| Item | Value |
|---|---|
| Events analysed | 613 (endpoint 465 · network 133 · identity 15) |
| Alerts | 9 (3 critical, 4 high, 2 medium) |
| Incidents after correlation | 1 — `INC-001` on `WS-FIN-02`, score 100/100, critical |
| Sources in the incident | endpoint, identity, network |
| False positives on the 5 clean hosts | 0 |

Kill chain detected, in order: Office → PowerShell (T1204.002, T1059.001) → Run key (T1547.001) → beaconing to
`cdn-update.top` (T1071.001) → LSASS dump (T1003.001) → brute force on `adm.backup` (T1110) → SMB to 4+ hosts
(T1021.002) → shadow copies deleted (T1490) → mass encryption (T1486).

## Screenshots

| Incident timeline | Alerts |
|---|---|
| ![Incident](docs/screenshots/incident.png) | ![Alerts](docs/screenshots/alerts.png) |
| **Rules** | **Live host scan** |
| ![Rules](docs/screenshots/rules.png) | ![Live](docs/screenshots/live.png) |

## Project structure

```
edr/engine.py      rule engine, threshold windows, XDR correlation, scoring
edr/rules.yaml     detection rules (ATT&CK mapped)
edr/telemetry.py   synthetic scenario + live /proc collector
app.py             Flask web console
tests/             pytest suite
```

## Limitations

- The demo telemetry is synthetic (fixed seed, reproducible). Live mode reads Linux processes only, not file, registry or network events.
- No response actions (isolation, kill): the console only recommends them.
- Rules are simple pattern matching; real products add behavioural models, kernel sensors and threat intelligence.

## Author

**Ronys Lino Madeira** — AI & cybersecurity engineer, founder of [TOVSEC](https://tovsec.com). MIT licence.

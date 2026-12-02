"""Telemetry sources: a reproducible attack scenario (synthetic) and a live Linux /proc snapshot."""
from __future__ import annotations
import os
import random
import time

T0 = 1_767_225_600  # fixed start time so results are reproducible


def scenario(seed: int = 7) -> list[dict]:
    """Synthetic events for 6 endpoints: background noise plus one full intrusion on WS-FIN-02."""
    rnd = random.Random(seed)
    ev = []
    hosts = ["WS-FIN-01", "WS-FIN-02", "WS-HR-01", "WS-DEV-01", "SRV-FILE-01", "SRV-DC-01"]
    users = {"WS-FIN-01": "m.rossi", "WS-FIN-02": "l.bianchi", "WS-HR-01": "g.verdi", "WS-DEV-01": "a.costa",
             "SRV-FILE-01": "SYSTEM", "SRV-DC-01": "SYSTEM"}
    benign = [("explorer.exe", "chrome.exe", "chrome.exe --type=renderer"), ("explorer.exe", "outlook.exe", "outlook.exe"),
              ("services.exe", "svchost.exe", "svchost.exe -k netsvcs"), ("explorer.exe", "code.exe", "code.exe ."),
              ("explorer.exe", "excel.exe", "excel.exe budget.xlsx")]
    for i in range(400):                       # normal activity over ~3 hours
        h = rnd.choice(hosts)
        p, img, cmd = rnd.choice(benign)
        ev.append(dict(ts=T0 + rnd.randint(0, 10800), source="endpoint", event="process_start", host=h, user=users[h],
                       parent=p, image=img, cmdline=cmd))
    for i in range(120):
        h = rnd.choice(hosts)
        ev.append(dict(ts=T0 + rnd.randint(0, 10800), source="network", event="connection", host=h, user=users[h],
                       dst_host=rnd.choice(["login.microsoftonline.com", "github.com", "intranet.local"]), dst_port=443))
    for i in range(3):                         # a couple of typos at login: below threshold, no alert
        ev.append(dict(ts=T0 + 900 + i * 40, source="identity", event="logon_failure", host="SRV-DC-01", user="m.rossi"))

    # --- intrusion on WS-FIN-02 (phishing -> execution -> C2 -> creds -> lateral -> ransomware)
    t, h, u = T0 + 3600, "WS-FIN-02", "l.bianchi"
    add = lambda dt, **k: ev.append(dict(ts=t + dt, host=k.pop("host", h), user=k.pop("user", u), **k))
    add(0, source="endpoint", event="process_start", parent="outlook.exe", image="winword.exe", cmdline="winword.exe Invoice_8841.docm")
    add(25, source="endpoint", event="process_start", parent="winword.exe", image="powershell.exe",
        cmdline="powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA")
    add(40, source="endpoint", event="registry_set", key=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater", value=r"C:\Users\Public\upd.exe")
    for k in range(8):
        add(60 + k * 70, source="network", event="connection", dst_host="cdn-update.top", dst_port=443)
    add(700, source="endpoint", event="process_start", parent="upd.exe", image="rundll32.exe",
        cmdline=r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 624 C:\Users\Public\l.dmp full")
    for k in range(12):
        add(900 + k * 6, source="identity", event="logon_failure", host="SRV-DC-01", user="adm.backup", src_host=h)
    for k, dst in enumerate(["SRV-FILE-01", "WS-FIN-01", "WS-HR-01", "WS-DEV-01", "SRV-DC-01"]):
        add(1100 + k * 30, source="network", event="connection", dst_host=dst, dst_port=445)
    add(1500, source="endpoint", event="process_start", parent="upd.exe", image="vssadmin.exe", cmdline="vssadmin.exe delete shadows /all /quiet")
    for k in range(60):
        add(1520 + k, source="endpoint", event="file_rename", path=f"D:\\Finance\\report_{k}.xlsx", new_path=f"D:\\Finance\\report_{k}.xlsx.locked")
    return sorted(ev, key=lambda e: e["ts"])


def live_linux() -> list[dict]:
    """Snapshot of running processes from /proc (Linux only). Read-only, no privileges needed."""
    out, now = [], time.time()
    if not os.path.isdir("/proc"):
        return out
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            cmd = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="ignore").strip()
            exe = os.readlink(f"/proc/{pid}/exe") if os.access(f"/proc/{pid}/exe", os.R_OK) else cmd.split(" ")[0]
            ppid = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[1]
            uid = next(l.split()[1] for l in open(f"/proc/{pid}/status") if l.startswith("Uid:"))
        except (OSError, StopIteration, IndexError):
            continue
        if cmd:
            out.append(dict(ts=now, source="endpoint", event="process_start", host=os.uname().nodename, user=f"uid:{uid}",
                            pid=int(pid), parent=f"pid:{ppid}", image=exe, cmdline=cmd))
    return out

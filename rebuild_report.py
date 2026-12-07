#!/usr/bin/env python3
"""Build the bench report again, with this app version's rules and layout, from saved data.

  python3 rebuild_report.py <folder>                      folder = a session folder (session.json, poll.csv, traps.csv)
  python3 rebuild_report.py <folder> --report report.html folder holds only poll.csv, traps.csv, results.csv and the
                                                          old report.html (e.g. copied off the Pi): the session is put
                                                          back together from those.
The new report goes to <folder>/rebuilt_<session>/report.html. The files you gave are not changed.
"""
from __future__ import annotations

import argparse
import csv
import datetime
import html
import json
import re
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import bench_app as b  # noqa: E402


def text(s):
    return html.unescape(re.sub(r"<[^>]+>", "", s or "")).strip()


def utc_ts(iso):
    return datetime.datetime.fromisoformat(iso).replace(tzinfo=datetime.timezone.utc).timestamp()


def reconstruct(folder, report):
    poll_rows = list(csv.DictReader(open(folder / "poll.csv", encoding="utf-8")))
    off = utc_ts(poll_rows[0]["time"]) - float(poll_rows[0]["epoch"])      # the Pi's clock zone, from poll.csv itself
    ep = lambda iso: utc_ts(iso) - off                                    # noqa: E731
    poll = b.load_poll(folder)
    rep = report.read_text(encoding="utf-8") if report and report.exists() else ""

    def meta_cell(label):
        m = re.search(r"<td>%s</td><td>([^<]*(?:<[^/][^>]*>[^<]*)*?)</td>" % re.escape(label), rep)
        return text(m.group(1)) if m else ""
    unit_s = meta_cell("Unit")
    m = re.match(r"(.*?)\s+\S*\s*serial\s+(.*)", unit_s)
    model_label, serial = (m.group(1).strip(" ·\u00a0"), m.group(2).strip()) if m else (unit_s, "")
    am = re.match(r"(\S+)\s*/\s*(\S+)\s*\((.*)\)", meta_cell("Agent / model reported"))
    hm = re.match(r"(\S+), community '(.*)'", meta_cell("Module address"))
    sess = re.search(r"<title>.*?(\d{8}_\d{6})</title>", rep)
    meta = {"operator": meta_cell("Operator").strip("-"), "serial": serial, "model_label": model_label,
            "battery": meta_cell("Battery fitted") or "no", "receiver_set": True, "notes": meta_cell("Notes").strip("-"),
            "bypass": "yes" if meta_cell("Bypass fitted").lower().startswith("yes") else
            ("no" if meta_cell("Bypass fitted").lower().startswith("no") else "unset"), "vscale": "auto", "off_v": b.OFF_V}
    s = {"created": poll_rows[0]["time"], "app": "rebuilt", "demo": False, "closed": True, "meta": meta,
         "conn": {"agent": am.group(1) if am else "", "model": am.group(2) if am else "", "sysName": am.group(3) if am else ""},
         "steps": {}, "restores": [], "events": [], "traps": [], "vscale_auto": {}, "oid_snaps": []}
    # commands and read-only rows per step / attempt, from the old report
    cmds, rows, na_reason = {}, {}, {}
    for sec in rep.split('<section class="step">')[1:]:
        sid = text(re.search(r"<h3>([^<]*)", sec).group(1)).split()[0]
        for k, att in enumerate(sec.split('<div class="att">')[1:], 1):
            lst = []
            for tr in re.findall(r"<tr><td>(\d\d:\d\d:\d\d)</td><td>([^<]*)<br><code>([^<]*?) = ([^<]*)</code></td><td>([^<]*)</td>"
                                 r"<td>([^<]*)</td><td>([^<]*)</td></tr>", att):
                lst.append(dict(clock=tr[0], label=text(tr[1]), oid=text(tr[2]), value=text(tr[3]), reply=text(tr[4]),
                                ms=float(text(tr[5]) or 0), readback=text(tr[6])))
            cmds[(sid, k)] = lst
            rr = []
            for tr in re.findall(r"<tr><td>([A-Z]+-[\w]+)</td><td>([^<]*)</td><td>([^<]*)</td><td>([^<]*)</td></tr>", att):
                rr.append(dict(id=tr[0], name=text(tr[1]), result=text(tr[2]), detail=text(tr[3]), value=None))
            if rr:
                rows[(sid, k)] = rr
    for tr in re.findall(r"<tr><td class=id>([A-Z]-\d+)</td><td>[^<]*</td><td>(<span[^>]*>[^<]*</span>)</td><td>([^<]*)</td><td class=n>", rep):
        na_reason[tr[0]] = (text(tr[1]), text(tr[2]))
    # traps
    with open(folder / "traps.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            tid = r.get("catalog id", "?")
            vbs = [x.split("=", 1) for x in (r.get("varbinds") or "").split(" | ") if "=" in x]
            s["traps"].append(dict(t=ep(r["time"]), time=r["time"][:19], id=tid, name=b.TRAP_NAME.get(tid, "?"),
                                   src=r.get("from"), form=r.get("form"), vbs=vbs))
    # attempts
    with open(folder / "results.csv", encoding="utf-8") as f:
        res = list(csv.DictReader(f))
    for r in res:
        sid = r["step"]
        st = s["steps"].setdefault(sid, {"attempts": [], "override": None, "na": None})
        if not r.get("attempt"):
            if r["status"] in ("N/A", "SKIPPED"):
                st["na"] = {"kind": "na" if r["status"] == "N/A" else "skip",
                            "reason": na_reason.get(sid, ("", ""))[1] or r.get("why", ""), "time": r.get("start") or ""}
            continue
        n = int(r["attempt"])
        t_s, t_e = ep(r["start"]), ep(r["end"] or r["start"])
        pre = next((p for p in reversed(poll) if p["t"] <= t_s and p["ok"]), {}) or {}
        att = {"n": n, "started": t_s, "start_time": r["start"], "ended": t_e, "end_time": r["end"], "phase": "done",
               "cmds": [], "events": [], "answers": json.loads(r.get("answers") or "{}"), "notes": r.get("notes", ""),
               "evidence": {}, "verdict": r["verdict"], "why": r["why"], "unit": b.unit_cfg(meta), "app": "1.1",
               "pre": {"on": pre.get("on"), "st": pre.get("st"), "outTraps": pre.get("outTraps")}}
        day = r["start"][:10]
        for c in cmds.get((sid, n), []):
            t = ep("%sT%s" % (day, c["clock"]))
            att["cmds"].append(dict(t=t, time="%sT%s" % (day, c["clock"]), oid=c["oid"], value=c["value"], label=c["label"],
                                    reply=c["reply"], ms=c["ms"], readback=c["readback"], readback_err=None))
        if att["cmds"]:
            att["t0"] = att["cmds"][0]["t"]
            if att["t0"] < t_s:
                att["started"] = att["t0"]
        else:
            att["t0"] = t_s
        if (sid, n) in rows:
            att["rows"] = rows[(sid, n)]
        last = None
        for p in poll:                                    # module restarts = sysUpTime starting again
            if not (t_s <= p["t"] <= t_e) or not p["ok"] or p.get("up") is None:
                continue
            if last and p["up"] < last[1] + (p["t"] - last[0]) * 100 - 1500:
                att["events"].append(dict(t=p["t"], time=b.now_iso(p["t"]), kind="module_rebooted",
                                          text="sysUpTime restarted (now %.0f s) - the module rebooted" % (p["up"] / 100)))
            last = (p["t"], p["up"])
        for tr in s["traps"]:
            if t_s - 0.5 <= tr["t"] <= t_e + 0.5:
                tr["step"] = sid
        st["attempts"].append(att)
    skip = sorted({w for p in poll_rows for w in re.findall(r"no longer polled", p.get("event", ""))})
    return s, (sess.group(1) if sess else "session"), (hm.group(1) if hm else "?"), (hm.group(2) if hm else "?"), \
        (meta_cell("Test machine").split(" ")[0] or "?")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder")
    ap.add_argument("--report", help="the old report.html (needed when there is no session.json)")
    a = ap.parse_args()
    folder = Path(a.folder).resolve()
    if (folder / "session.json").exists():
        s = json.loads((folder / "session.json").read_text(encoding="utf-8"))
        c = s.get("conn", {})
        digits = re.sub(r"[^0-9]", "", s.get("created", ""))[:14]
        name = "%s_%s" % (digits[:8], digits[8:]) if len(digits) == 14 else folder.name
        host, comm, me = c.get("host", "?"), c.get("community", "?"), c.get("pi", "?")
    else:
        rep = Path(a.report) if a.report else folder / "report.html"
        s, name, host, comm, me = reconstruct(folder, rep)
    out = folder / ("rebuilt_" + name)
    out.mkdir(exist_ok=True)
    for f in ("poll.csv", "traps.csv", "events.jsonl"):
        if (folder / f).exists():
            shutil.copy2(folder / f, out / f)
    for f in folder.glob("poll_v*.csv"):
        shutil.copy2(f, out / f.name)

    def save():
        (out / "session.json").write_text(json.dumps(s, indent=1, default=str), encoding="utf-8")
    app = SimpleNamespace(s=s, dir=out, me=me, listener=True, skip_count={}, save=save,
                          a=SimpleNamespace(host=host, community=comm, trap_port=162, lost_after=b.LOST_S))
    b.build_report(app)
    save()
    print("report:", out / "report.html")


if __name__ == "__main__":
    main()

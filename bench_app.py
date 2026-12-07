#!/usr/bin/env python3
"""ISR301 SNMP guided bench test: a web page that walks the operator through every trap and every
control function one at a time, records everything, and builds a report.

  sudo python3 bench_app.py            then open http://<this machine>:8080   (sudo: traps use UDP 162)
  python3 bench_app.py --demo          practice run against a simulated UPS (no hardware, no sudo)

What it records (bench_sessions/<date_time>/):
  poll.csv      one row per second: SNMP answered?, ping, sysUpTime, output source/voltage, input voltage,
                battery status, alarms, 8.2/8.3/8.4 read-backs, snmpOutTraps.  Keeps going through outages.
  traps.csv     every trap received
  events.jsonl  every command sent and its reply, module lost / back / rebooted, output on / off,
                operator answers
  session.json  the plan, every attempt of every step, verdicts
  report.html   built from the above (button "Build report")
The ISR301 on the bench has no battery: when AC goes, the module goes too.  The poller treats "no answer"
as data (module lost), notices when it answers again and whether sysUpTime restarted (module rebooted),
and every step can be retried; all attempts are kept.
Standard library only.
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime
import html
import io
import json
import os
import platform
import socket
import subprocess
import sys
import threading
import time
import traceback
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import isitepro_oid_catalog as cat  # noqa: E402
import isr_snmp_function_test as ft  # noqa: E402
from isr_snmp_function_test import R, SRC, Client, Mock, TrapListener, build_msg  # noqa: E402

VERSION = "1.1"
SYSUP = "1.3.6.1.2.1.1.3.0"
POLL = [("up", SYSUP), ("src", R + ".4.1.0"), ("outV", R + ".4.4.1.2.1"), ("inV", R + ".3.3.1.3.1"),
        ("batt", R + ".2.1.0"), ("onBatt", R + ".2.2.0"), ("alarms", R + ".6.1.0"), ("s82", R + ".8.2.0"),
        ("s83", R + ".8.3.0"), ("s84", R + ".8.4.0"), ("test", R + ".7.3.0"), ("outTraps", "1.3.6.1.2.1.11.29.0"),
        ("ppc", cat.PPC + ".4.1.1.0"), ("load", R + ".4.4.1.5.1"), ("outW", R + ".4.4.1.4.1"), ("outHz", R + ".4.2.0")]
POLL_KEYS = [k for k, _ in POLL]
DERIVED = ["outV_V", "inV_V", "state", "alarm_ids", "state_why"]     # extra poll.csv columns (worked out here)
ALARM_DESCR = R + ".6.2.1.2"
IDENT = [("agent", R + ".1.4.0"), ("model", R + ".1.2.0"), ("upsFw", R + ".1.3.0"), ("sysName", "1.3.6.1.2.1.1.5.0"),
         ("sysDescr", "1.3.6.1.2.1.1.1.0"), ("mfr", R + ".1.1.0")]
TRAP_NAME = {t["id"]: t["name"] for t in cat.TRAPS}
CAT_BY_OID = {o["oid"]: o for o in cat.O}
VOLT_OIDS = {o["oid"] for o in cat.O if "Voltage" in o["name"] and o["oid"].startswith(R)
             and o["name"] != "upsBatteryVoltage"}        # battery voltage is 0.1 V by RFC 1628


def _dyn_name(oid):
    for col, nm in (("1", "upsAlarmId"), ("2", "upsAlarmDescr"), ("3", "upsAlarmTime")):
        if oid.startswith(R + ".6.2.1.%s." % col):
            return "%s.%s" % (nm, oid.rsplit(".", 1)[-1])
    return ""
CTL = {c["id"]: c for c in cat.CONTROLS}
OFF_V = ft.OFF_V
YN = ["yes", "no", "unsure"]


def now_iso(t=None):
    return datetime.datetime.fromtimestamp(t or time.time()).isoformat(timespec="seconds")


PPC_ST = {1: "unknown", 2: "onLine", 3: "onBattery", 4: "onBoost", 5: "sleeping", 6: "onBypass", 7: "rebooting",
          8: "standBy", 9: "onBuck"}
STATE_TXT = {"on": "ON (inverter)", "bypass": "BYPASS (inverter off, load on input)", "off": "OFF", None: "unknown"}
DEFAULT_UNIT = {"bypass": "unset", "vscale": "auto", "off_v": OFF_V}


def unit_cfg(meta):
    u = dict(DEFAULT_UNIT)
    u.update({k: meta[k] for k in DEFAULT_UNIT if meta.get(k) not in (None, "")})
    try:
        u["off_v"] = float(u["off_v"])
    except (TypeError, ValueError):
        u["off_v"] = float(OFF_V)
    return u


def volts(raw, key, unit, auto):
    """Scaled volts from a raw upsOutputVoltage / upsInputVoltage. RFC 1628 says 1 V units; the bench unit has served
    0.1 V (1200 for 120 V). auto: a key is taken as 0.1 V once it has read over 400 (no ISR reads that in volts)."""
    if not isinstance(raw, int):
        return None
    f = {"1": 1.0, "0.1": 0.1}.get(str(unit["vscale"]))
    if f is None:
        f = 0.1 if auto.get(key) else 1.0
    return round(raw * f, 1)


def classify(d, alarms, unit):
    """Output state from every state OID, not from the voltage alone.
    Returns (state, why): state 'on' = inverter supplies the load, 'bypass' = inverter off and the load is on the
    input through the bypass relay, 'off' = no output, None = cannot tell.
      bypass signs : upsOutputSource 4, PPC upsBaseOutputStatus 6, alarm upsAlarmOnBypass (9)
      off signs    : upsOutputSource 1 / 2 (28062 serves 1 for off, D-9), PPC 5 / 7 / 8, alarms 11 / 12 / 14 / 15
      on signs     : upsOutputSource 3 / 5 / 6 / 7, PPC 2 / 3 / 4 / 9
      voltage      : below the off limit = off (reliable); above it means little, the DSP copies the input voltage
                     to the output reading while on bypass.
    A unit with no bypass fitted still flags bypass when the inverter stops (the DSP requests it regardless), so
    there the bypass signs mean OFF."""
    src, ppc, v = d.get("src"), d.get("ppc"), d.get("outV_V")
    al = set(alarms or [])
    why = []
    byp = [x for x, c in (("source=bypass", src == 4), ("PPC=onBypass", ppc == 6), ("alarm OnBypass", 9 in al)) if c]
    off = [x for x, c in (("source=%s" % SRC.get(src), src in (1, 2)), ("PPC=%s" % PPC_ST.get(ppc), ppc in (5, 7, 8)),
                          ("alarm OutputOffAsRequested", 11 in al), ("alarm UpsOffAsRequested", 12 in al),
                          ("alarm UpsOutputOff", 14 in al), ("alarm UpsSystemOff", 15 in al)) if c]
    on = [x for x, c in (("source=%s" % SRC.get(src), src in (3, 5, 6, 7)), ("PPC=%s" % PPC_ST.get(ppc), ppc in (2, 3, 4, 9))) if c]
    low = isinstance(v, (int, float)) and v < unit["off_v"]
    if byp:
        st = "bypass" if unit["bypass"] == "yes" else "off"
        why = byp + ([] if st == "bypass" else ["no bypass fitted: output is off"])
    elif off:
        st, why = "off", off
    elif low:
        st, why = "off", ["%.0f V < %.0f V" % (v, unit["off_v"])] + (["but " + ", ".join(on)] if on else [])
    elif on:
        st, why = "on", on
    elif isinstance(v, (int, float)):
        st, why = "on", ["%.0f V" % v]
    else:
        return None, ""
    return st, "; ".join(why)


# ====================================================================== the test plan
def Q(key, text, opts=None, text_bypass=None, only=None):
    q = {"key": key, "text": text, "opts": opts or YN}
    if text_bypass:
        q["text_bypass"] = text_bypass        # wording used when the unit has a bypass
    if only:
        q["only"] = only                      # "bypass": asked only when the unit has a bypass
    return q


Q_OFF = Q("out_off", "Did the UPS output turn OFF (load off)?",
          text_bypass="Did the INVERTER turn off (load dropped, or moved to bypass)?")
Q_BYP = Q("load_bypass", "Did the load stay powered from the input (transfer to bypass) instead of dropping?",
          ["yes, on bypass", "no, load dropped", "unsure"], only="bypass")
Q_ON = Q("out_on", "Did the UPS output turn ON (load on)?",
         text_bypass="Did the INVERTER take the load again (back from bypass / off to inverter)?")
Q_BACK = Q("out_back", "Did the output come back ON by itself?",
           text_bypass="Did the INVERTER take the load back by itself (off bypass)?")
Q_STAY = Q("out_stayed", "Did the output stay ON the whole time?",
           text_bypass="Did the inverter stay on the whole time (no transfer to bypass)?")
Q_UNIT = Q("unit_off", "Did the whole UPS / SNMP module lose power (display or LEDs dark)?")
Q_VIS = Q("visible", "Did anything visible happen on the UPS (output, display, alarm, beeper)?")


def ctl(cid, title, effect, delay, cmds=None, watch=None, pre=None, rb=None, questions=None, needs_battery=False,
        why="", how=None, traps=()):
    c = CTL[cid]
    cmds = cmds or [{"at": 0, "oid": c["oid"], "value": c["value"], "label": "%s = %s" % (c["name"].split(" (")[0].split(" =")[0], _vtxt(c["value"]))}]
    if watch is None:
        watch = {"none": 12, "reject": 8, "test": 40, "off": delay + 60, "on": delay + 60, "offon": delay + 90,
                 "stay_on": delay + 45}[effect]
    if questions is None:
        questions = {"none": [Q_VIS], "reject": [Q_VIS], "test": [Q_VIS], "off": [Q_OFF, Q_BYP, Q_UNIT],
                     "on": [Q_ON], "offon": [Q_OFF, Q_BYP, Q_BACK, Q_UNIT], "stay_on": [Q_STAY]}[effect]
    return dict(id=cid, sec="Control functions (SNMP SET)", kind="control", title=title, effect=effect, delay=delay,
                cmds=cmds, watch=watch, pre=pre, rb=rb, questions=questions, needs_battery=needs_battery,
                frame=c["frame"], dsp=c["dsp"], bench=c["bench"], expect=c["expect"], safety=c["safety"], why=why,
                how=how or [], traps=list(traps))


def _vtxt(v):
    if isinstance(v, tuple):
        return v[1].rsplit(".", 1)[-1] if v[0] == "oid" else str(v)
    return str(v)


PLAN = [
    dict(id="S-1", sec="Set-up", kind="info", title="Connection and unit details",
         why="Confirms the Pi can reach the module and records which unit and firmware is under test.",
         how=["Fill in the operator, unit serial and whether a battery is fitted. Set the unit type (bypass fitted or not) "
              "and the voltage units under Unit settings on the left.",
              "On the module web page (SNMP settings) the community's manager address and the trap receiver "
              "must both be this Pi's address (shown at the top of this page). Tick the box once done.",
              "Press Check connection."]),
    dict(id="S-2", sec="Set-up", kind="readonly", title="Read-only conformance (every supported OID)",
         why="GETs all 119 catalogued objects, walks the MIB trees and checks access rules. Changes nothing.",
         how=["Press Run. Takes about 30 s."]),
    dict(id="S-3", sec="Set-up", kind="readonly", title="Writable objects: set, read back, restore",
         only=["W"], writes=True,
         why="Writes every read-write object that is not a control: test text into sysContact, sysName, sysLocation, "
             "upsIdentName and upsIdentAttachedDevices (the original is put back), each upsConfig object with the value "
             "it already has, and the upsTestSpinLock rule. The UPS output is not affected.",
         how=["Press Start. Takes about 10 s.",
              "If a text write fails half-way, check the values on the module web page (the report lists the originals)."]),
    dict(id="T-3", sec="Traps (one at a time)", kind="trap", title="Trap: nsNotifyRestart (SNMP settings saved)",
         expect_traps=["T-3"], post_wait=60,
         why="The agent re-reads its configuration when SNMP settings are saved and sends nsNotifyRestart.",
         how=["Press Start.", "On the module web page open the SNMP settings and press Save (no changes needed).",
              "Press I've done it. The step finishes when the trap arrives (or after 60 s)."]),
    dict(id="T-1", sec="Traps (one at a time)", kind="trap", title="Trap: coldStart (module reboot)",
         expect_traps=["T-1"], optional_traps=["T-2"], post_wait=180,
         why="After a module restart the agent sends coldStart. Also proves the poller sees the module go and come back.",
         how=["Press Start.", "Restart the SNMP module from its web page (Reboot / Restart). Do NOT remove AC: "
              "with no battery that also turns the UPS off - that is step P-1.",
              "Press I've done it. Wait until the module answers again; the step finishes when coldStart arrives "
              "(or after 3 min)."]),
    ctl("C-1", "upsShutdownType = 1 (output)", "none", 0, rb=1,
        why="Selects what a later shutdown turns off. No visible effect expected; the read-back should be 1."),
    ctl("C-8", "upsAutoRestart = 2 (off)", "none", 0, rb=2,
        why="Turns automatic restart after AC return off. No visible effect; read-back should be 2."),
    ctl("C-7", "upsAutoRestart = 1 (on)", "none", 0, rb=1,
        why="Turns automatic restart back on (the normal setting). Read-back should be 1."),
    ctl("C-9", "upsTestId = quick battery test", "test", 0, needs_battery=True, traps=["T-5"],
        why="Starts a battery test; upsTestResultsSummary should change and upsTrapTestCompleted should arrive. "
            "Needs a battery (the DSP's test command is also a stub)."),
    ctl("C-10", "upsTestId = abort test", "none", 0,
        why="Aborts a running test. Only the SNMP reply is judged."),
    ctl("C-4", "upsShutdownAfterDelay = 1000 (out of range)", "reject", 0,
        why="RFC 1628 allows 1..999. The agent should reject 1000 (badValue). If it is accepted the app sends a "
            "cancel (8.2 = -1) at once."),
    ctl("C-2", "upsShutdownAfterDelay = 30 (delayed shutdown)", "off", 30, pre="on", traps=["T-6"],
        why="The main remote-shutdown function: output should turn off 30 s after the SET."),
    ctl("C-5", "upsStartupAfterDelay = 10 (delayed start-up)", "on", 10, pre="off", traps=["T-7"],
        why="Turns the output back on 10 s after the SET. Needs the output OFF first (C-2 leaves it off)."),
    ctl("C-3", "upsShutdownAfterDelay cancel (arm 60 s, cancel at 15 s)", "stay_on", 60, pre="on",
        cmds=[{"at": 0, "oid": R + ".8.2.0", "value": 60, "label": "upsShutdownAfterDelay = 60 (arm)"},
              {"at": 15, "oid": R + ".8.2.0", "value": -1, "label": "upsShutdownAfterDelay = -1 (cancel)"}],
        why="Arms a 60 s shutdown, cancels it after 15 s, and checks the output stays on. Only meaningful if C-2 "
            "really shut the output off."),
    ctl("C-6", "upsRebootWithDuration = 10 (off 10 s, then on)", "offon", 10, pre="on", traps=["T-6", "T-7"],
        why="Output off now, back on after 10 s."),
    ctl("C-11", "PPC upsSmartControlUpsOff = 2", "off", 1, pre="on",
        why="Second, vendor-MIB way to turn the output off (maps to a 1 s shutdown)."),
    ctl("C-13", "PPC upsSmartControlUpsOn = 2", "on", 1, pre="off",
        why="Vendor-MIB way to turn the output on (maps to a 1 s start-up)."),
    ctl("C-12", "PPC upsSmartControlRebootUps = 2", "offon", 5, pre="on",
        why="Vendor-MIB reboot (maps to off 5 s, then on)."),
    dict(id="P-1", sec="Power", kind="power", title="AC power loss and return", post_wait=240,
         expect_traps=[], optional_traps=["T-4", "T-7", "T-1", "T-6"],
         why="With a battery: on-battery trap (T-4) and alarm-removed (T-7) on return. Without a battery the UPS "
             "and the module both lose power: records the outage, the recovery time and coldStart on return.",
         how=["Press Start.", "Switch the UPS AC input OFF. Wait about 30 s (watch the status bar go red).",
              "Switch AC back ON, then press I've done it.",
              "The step finishes when the module answers again and coldStart arrives (or after 4 min)."]),
    dict(id="T-4", sec="Power", kind="trap", title="Trap: upsTrapOnBattery / AlarmEntryRemoved (battery)",
         expect_traps=["T-4", "T-7"], post_wait=120, needs_battery=True,
         why="Needs a battery: AC off puts the UPS on battery (T-4), AC on clears the alarm (T-7).",
         how=["Press Start.", "Switch AC off for 20 s, then on again.", "Press I've done it."]),
]
STEP = {s["id"]: s for s in PLAN}
for s in PLAN:
    s.setdefault("needs_battery", False)
    if s["kind"] in ("trap", "power"):
        s.setdefault("questions", [Q("did", "Did you do the action as described?", ["yes", "no"])])


# ====================================================================== demo UPS
class DemoUPS(Mock):
    """Simulated ISR301 with no battery, for practice: AC off kills the module too.
    like28062=False: every control works as RFC 1628 says.
    like28062=True : controls behave as the 11-16..11-25 bench saw on the real module (8.1 / 8.2 / tests / PPC
                     off and on accepted but do nothing, 8.2 takes 1000, 8.3 badValue, 8.4 works but answers badValue)."""

    def __init__(self, trap_port, like28062=False):
        super().__init__(trap_port)
        self.like28062 = like28062
        self.bypass = False             # set from the page's unit settings: a bypass unit goes to bypass when the inverter stops
        self.dead, self.boot, self.gens, self.dl = False, time.time(), {}, {}
        self.db[R + ".3.3.1.3.1"] = (0x02, 1200 if like28062 else 120)     # 28062 bench: 0.1 V units
        self._out(True, quiet=True)
        self.db[R + ".8.2.0"] = self.db[R + ".8.3.0"] = self.db[R + ".8.4.0"] = (0x02, 0)

    def _later(self, s, fn):
        t = threading.Timer(s, fn)
        t.daemon = True
        t.start()

    def _out(self, on, quiet=False):
        byp = not on and self.bypass
        vin = self.db[R + ".3.3.1.3.1"][1]
        self.db[R + ".4.1.0"] = (0x02, 3 if on else 4 if byp else (1 if self.like28062 else 2))
        self.db[R + ".4.4.1.2.1"] = (0x02, vin if (on or byp) else 0)       # on bypass the DSP reports the input
        self.db[cat.PPC + ".4.1.1.0"] = (0x02, 2 if on else 6 if byp else 8)
        self.db[R + ".4.4.1.5.1"] = (0x02, 7 if (on or byp) else 0)
        for k in [k for k in self.db if k.startswith(R + ".6.2.1.") and not k.endswith(".1")]:
            del self.db[k]                                     # row 1 = the permanent BatteryBad of the bench unit
        if not on:
            aid = 9 if byp else 14
            self.db[R + ".6.2.1.1.2"] = (0x02, 2)
            self.db[R + ".6.2.1.2.2"] = (0x06, cat.WELL_KNOWN + ".%d" % aid)
            self.db[R + ".6.2.1.3.2"] = (0x43, 0)
        self.keys = sorted(self.db, key=ft.oid_key)
        if not quiet and not self.dead:
            n = 14
            self.trap(cat.NS_ENT, 6, 4 if on else 3, [(R + ".6.2.1.1.%d" % n, n),
                                                      (R + ".6.2.1.2.%d" % n, ("oid", cat.WELL_KNOWN + ".%d" % n))])

    def _arm(self, key, secs, fn):
        g = self.gens[key] = self.gens.get(key, 0) + 1
        self.dl[key] = time.time() + secs

        def fire():
            if self.gens.get(key) == g:            # not cancelled / re-armed since
                self.dl.pop(key, None)
                fn()
        self._later(secs, fire)

    def _cancel(self, key):
        self.gens[key] = self.gens.get(key, 0) + 1
        self.dl.pop(key, None)

    def action(self, name):
        if name == "ac-off":
            self.dead = True
            self._out(False, quiet=True)
        elif name == "ac-on":
            def up():
                self.dead, self.boot = False, time.time()
                self._out(True, quiet=True)
                self.trap(cat.SYSOID, 0, 0, [])
            self._later(4, up)
        elif name == "reboot-module":
            self.trap(cat.NS_ENT, 6, 2, [])
            self.dead = True

            def up():
                self.dead, self.boot = False, time.time()
                self.trap(cat.SYSOID, 0, 0, [])
            self._later(6, up)
        elif name == "save-snmp":
            self.trap(cat.NS_ENT, 6, 3, [])

    def handle(self, d):
        if self.dead:
            return None
        now = time.time()
        self.db[SYSUP] = (0x43, int((now - self.boot) * 100))
        for k in ("8.2", "8.3", "8.4"):
            self.db[R + "." + k + ".0"] = (0x02, max(0, int(round(self.dl[k] - now))) if k in self.dl else 0)
        if d["tag"] == 0xA3 and len(d["vbs"]) == 1 and d["community"] == self.RW_COMMUNITY:
            o, t, val = d["vbs"][0]
            ctl_oids = {R + ".8.1.0", R + ".8.2.0", R + ".8.3.0", R + ".8.4.0", R + ".8.5.0", R + ".7.1.0",
                        cat.PPC + ".6.2.1.0", cat.PPC + ".6.2.2.0", cat.PPC + ".6.2.6.0"}
            if o in ctl_oids and self.like28062:
                if o != R + ".7.1.0" and t != 0x02:
                    return build_msg(d["version"], d["community"], 0xA2, d["rid"], 3 if d["version"] == 0 else 7, 1,
                                     [(o, ("tag", t, val))])
                if o == R + ".8.4.0" and t == 0x02 and val > 0:
                    self._out(False)
                    self._arm("8.4", val, lambda: self._out(True))
                    time.sleep(0.6)
                    return build_msg(d["version"], d["community"], 0xA2, d["rid"], 3, 1, [(o, ("tag", t, val))])
                if o == cat.PPC + ".6.2.2.0" and val == 2:
                    self._out(False)
                    self._arm("8.4", 5, lambda: self._out(True))
                    return build_msg(d["version"], d["community"], 0xA2, d["rid"], 0, 0, [(o, ("tag", t, val))])
                if o == R + ".8.5.0":
                    self.db[o] = (t, val)
                    return build_msg(d["version"], d["community"], 0xA2, d["rid"], 0, 0, [(o, ("tag", t, val))])
                es = 3 if o == R + ".8.3.0" else 0               # everything else: accepted, nothing happens
                return build_msg(d["version"], d["community"], 0xA2, d["rid"], es, 1 if es else 0, [(o, ("tag", t, val))])
            if o in ctl_oids:
                es = 0
                if o == R + ".8.2.0":
                    if t != 0x02 or val > 999:
                        es = 3
                    elif val < 0:
                        self._cancel("8.2")
                    else:
                        self._arm("8.2", max(val, 0.2), lambda: self._out(False))
                elif o == R + ".8.3.0":
                    self._arm("8.3", max(val, 0.2), lambda: self._out(True))
                elif o == R + ".8.4.0":
                    self._out(False)
                    self._arm("8.4", max(val, 0.2), lambda: self._out(True))
                elif o in (R + ".8.1.0", R + ".8.5.0"):
                    self.db[o] = (t, val)
                elif o == R + ".7.1.0":
                    self.db[o] = (t, val)
                    if isinstance(val, str) and val.endswith(".4"):
                        self.db[R + ".7.3.0"] = (0x02, 5)

                        def done():
                            self.db[R + ".7.3.0"] = (0x02, 1)
                            self.trap(cat.NS_ENT, 6, 2, [(R + ".7.%d.0" % i, 0) for i in range(1, 7)])
                        self._later(6, done)
                elif val == 2:
                    if o.endswith("6.2.1.0"):
                        self._arm("8.2", 1, lambda: self._out(False))
                    elif o.endswith("6.2.2.0"):
                        self._out(False)
                        self._arm("8.4", 5, lambda: self._out(True))
                    else:
                        self._arm("8.3", 1, lambda: self._out(True))
                return build_msg(d["version"], d["community"], 0xA2, d["rid"], es, 1 if es else 0, [(o, ("tag", t, val))])
        return super().handle(d)


# ====================================================================== the app
class App:
    def __init__(self, a):
        self.a = a
        self.lock = threading.RLock()
        self.demo = None
        if a.demo:
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            probe.bind(("127.0.0.1", 0))
            a.trap_port = probe.getsockname()[1]
            probe.close()
            self.demo = DemoUPS(a.trap_port, like28062=(a.demo == "28062"))
            self.demo.start()
            a.host, a.port, a.community, a.bind, a.trap_bind = "127.0.0.1", self.demo.port, Mock.RW_COMMUNITY, None, "127.0.0.1"
            a.ro_community = Mock.RO_COMMUNITY
        self.me = "127.0.0.1" if a.demo else (ft_source_ip(a.host) or "?")
        self.root = root = Path(a.out) if a.out else HERE / ("bench_sessions_demo" if a.demo else "bench_sessions")
        root.mkdir(parents=True, exist_ok=True)
        self.dir, self.s = self._open_session(root, a.new)
        self.cmd = Client(a.host, a.port, a.community, False, 3.0, 0, a.bind)
        self.poll_c = Client(a.host, a.port, a.community, False, 0.9, 0, a.bind)
        self.hist = collections.deque(maxlen=7200)
        self.live = {}
        self.mod_state, self.fails, self.lost_at, self.last_up, self.last_up_t, self.out_on = "unknown", 0, None, None, None, None
        self.ping = None
        self.out_st, self.alarm_ids, self.alarm_t, self.poll_skip = None, [], 0.0, set()
        self.oid_job = {"running": False, "done": 0, "total": 0, "mode": "", "rows": [], "time": None, "prev": {}}
        self.cur = None            # {"id", "att", "phase", ...} the running attempt
        self.stop_watch = False
        self.done_flag = False
        self.listener, self.trap_err, self.seen_traps = None, "", 0
        try:
            self.listener = TrapListener(a.trap_bind, a.trap_port, self.dir / "traps.csv", echo=False)
            self.listener.start()
        except OSError as e:
            self.trap_err = ("Trap receiver NOT running: cannot listen on UDP %d (%s). Run with sudo, or stop "
                             "trap_monitor.py / the other test first." % (a.trap_port, e.strerror or e))
        self._open_files()
        self._sync_demo()
        self.event("app", "bench app %s started (%s), module %s:%d community '%s', this machine %s%s" % (
            VERSION, "DEMO" if a.demo else "live", a.host, a.port, a.community, self.me,
            "" if self.listener else "; " + self.trap_err))
        for fn in (self._poll_loop, self._ping_loop):
            threading.Thread(target=fn, daemon=True).start()

    POLL_HEAD = ["time", "epoch", "snmp_ok", "ms", "ping", "module"] + POLL_KEYS + DERIVED + ["step", "event"]

    def _open_files(self):
        p = self.dir / "poll.csv"
        if p.exists() and p.stat().st_size:
            with open(p, encoding="utf-8") as f:
                head = f.readline().strip().split(",")
            if head != self.POLL_HEAD:                 # written by an older app version: keep it, start a new file
                n = 1
                while (self.dir / ("poll_v%d.csv" % n)).exists():
                    n += 1
                os.replace(p, self.dir / ("poll_v%d.csv" % n))
        self.poll_f = open(p, "a", newline="", encoding="utf-8")
        self.poll_w = csv.writer(self.poll_f)
        if self.poll_f.tell() == 0:
            self.poll_w.writerow(self.POLL_HEAD)
        self.events_f = open(self.dir / "events.jsonl", "a", encoding="utf-8")
        if self.listener:
            f = open(self.dir / "traps.csv", "a", newline="", encoding="utf-8")
            old, w = self.listener.f, csv.writer(f)
            if f.tell() == 0:
                w.writerow(["time", "from", "kind", "enterprise / trapOID", "generic", "specific", "catalog id", "form", "varbinds"])
                f.flush()
            if os.path.abspath(os.fspath(old.name)) != os.path.abspath(os.fspath(f.name)):
                self.listener.f, self.listener.w = f, w
                old.close()
            else:
                f.close()

    def unit(self):
        return unit_cfg(self.s["meta"])

    def _sync_demo(self):
        if self.demo:
            was = self.demo.bypass
            self.demo.bypass = self.unit()["bypass"] == "yes"
            if was != self.demo.bypass and self.demo.db[R + ".4.1.0"][1] != 3:
                self.demo._out(False, quiet=True)          # redo the off state for the new unit type

    def new_session(self, keep):
        """Close this session (report built) and start a fresh one; the poller and trap receiver keep running."""
        with self.lock:
            if self.cur:
                return {"error": "Step %s is still open - finish it (or save its answers) first." % self.cur["id"]}
        try:
            build_report(self)
        except Exception:
            traceback.print_exc()
        old_dir = self.dir.name
        self.event("app", "Session closed by the operator; a new session is started")
        with self.lock:
            self.s["closed"] = True
            self.save()
            meta = dict(self.s["meta"])
            vauto = dict(self.s.get("vscale_auto", {}))
            conn = dict(self.s.get("conn", {}))
            d, s = self._open_session(self.root, True)
            if keep:
                s["meta"].update({k: v for k, v in meta.items() if k != "notes"})
                s["vscale_auto"] = vauto
            self.poll_f.close()
            self.events_f.close()
            self.dir, self.s = d, s
            self._open_files()
            self.out_st = None
            self.save()
        self._sync_demo()
        self.event("app", "New session %s (previous %s%s), bench app %s, module %s:%d" % (
            d.name, old_dir, ", unit settings kept" if keep else "", VERSION, self.a.host, self.a.port))
        if conn and keep:
            self.event("note", "Previous session's unit: agent %s, model %s" % (conn.get("agent"), conn.get("model")))
        return {"ok": True, "session": d.name, "previous": old_dir}

    # ------------------------------------------------------------ session store
    def _open_session(self, root, new):
        if not new:
            for d in sorted(root.glob("20*"), reverse=True):
                p = d / "session.json"
                if p.exists():
                    try:
                        s = json.loads(p.read_text(encoding="utf-8"))
                        if not s.get("closed"):
                            for k, v in DEFAULT_UNIT.items():       # session from app 1.0
                                s["meta"].setdefault(k, v)
                            s.setdefault("vscale_auto", {})
                            s.setdefault("oid_snaps", [])
                            return d, s
                    except Exception:
                        pass
                break
        d = root / datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        d.mkdir(parents=True, exist_ok=True)
        s = {"created": now_iso(), "app": VERSION, "demo": self.a.demo or False, "closed": False,
             "meta": {"operator": "", "serial": "", "model_label": "ISR301UB46C-A1A2A10B", "battery": "no",
                      "receiver_set": False, "notes": "", **DEFAULT_UNIT},
             "conn": {}, "steps": {}, "restores": [], "events": [], "traps": [], "vscale_auto": {}, "oid_snaps": []}
        return d, s

    def save(self):
        """Never raises: a failed save is retried at the next event (events.jsonl / poll.csv still have everything)."""
        with self.lock:
            try:
                data = json.dumps(self.s, indent=1, default=str)
            except Exception as e:
                print("session not saved (encode):", e)
                return
            tmp = self.dir / "session.json.tmp"
            for i in range(6):
                try:
                    tmp.write_text(data, encoding="utf-8")
                    os.replace(tmp, self.dir / "session.json")
                    return
                except OSError as e:               # e.g. a virus scanner holding the file on Windows
                    err = e
                    time.sleep(0.05 * (i + 1))
            print("session.json not saved this time:", err)

    def event(self, kind, text, **kw):
        e = dict(t=time.time(), time=now_iso(), kind=kind, text=text, **kw)
        with self.lock:
            if self.cur:
                e["step"], e["attempt"] = self.cur["id"], self.cur["att"]["n"]
                self.cur["att"]["events"].append(e)
            self.s["events"].append(e)
            self.events_f.write(json.dumps(e, default=str) + "\n")
            self.events_f.flush()
            self.save()
        return e

    # ------------------------------------------------------------ poller
    def _ping_loop(self):
        win = platform.system() == "Windows"
        while True:
            try:
                cmd = ["ping", "-n", "1", "-w", "800", self.a.host] if win else ["ping", "-c", "1", "-W", "1", self.a.host]
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=4)
                self.ping = r.returncode == 0 and ("TTL=" in r.stdout.upper() if win else True)
            except (OSError, subprocess.SubprocessError):
                self.ping = None
            time.sleep(2)

    def _sample(self):
        """One GET with every poll object. An object the agent does not serve (noSuchName) is dropped from later polls."""
        d, ok, ms = {}, False, None
        want = [(k, o) for k, o in POLL if k not in self.poll_skip]
        try:
            for _ in range(3):
                es, ei, vbs, ms = self.poll_c.request(0xA0, [(o, None) for _, o in want], retries=0)
                if es == 2 and 1 <= ei <= len(want):            # noSuchName: drop that object, ask again
                    k = want[ei - 1][0]
                    self.poll_skip.add(k)
                    self.event("note", "Poll: the agent does not serve %s (%s) - no longer polled" % (k, want[ei - 1][1]))
                    want = want[:ei - 1] + want[ei:]
                    continue
                if es:
                    for k, o in want:
                        r = self.poll_c.get(o, retries=0)
                        d[k] = None if r.err else r.val
                    ok = any(v is not None for v in d.values())
                else:
                    d, ok = {k: (None if isinstance(v, tuple) else v) for (k, _), (_, _, v) in zip(want, vbs)}, True
                break
        except socket.timeout:
            pass
        return d, ok, ms

    def _alarms(self):
        """Alarm ids in the upsAlarmTable (walk of upsAlarmDescr), every 3 s. None = could not read."""
        if time.time() - self.alarm_t < 3:
            return self.alarm_ids
        self.alarm_t = time.time()
        rows, cur = [], ALARM_DESCR
        for _ in range(40):
            r = self.poll_c.next(cur)
            if r.err == "timeout":
                return self.alarm_ids                    # keep the last list
            if r.err or not r.oid.startswith(ALARM_DESCR + "."):
                break
            rows.append(r)
            cur = r.oid
        ids = []
        for r in rows:
            try:
                ids.append(int(str(r.val).rsplit(".", 1)[-1]))
            except (ValueError, TypeError):
                pass
        self.alarm_ids = sorted(set(ids))
        return self.alarm_ids

    def _poll_loop(self):
        while True:
            t0 = time.time()
            try:
                self._poll_once()
            except Exception:
                traceback.print_exc()
            time.sleep(max(0.05, self.a.poll - (time.time() - t0)))

    def _poll_once(self):
        d, ok, ms = self._sample()
        t = time.time()
        evs = []
        unit = self.unit()
        if ok:
            vauto = self.s.setdefault("vscale_auto", {})
            for k in ("outV", "inV"):
                raw = d.get(k)
                if isinstance(raw, int) and raw > 400 and not vauto.get(k) and unit["vscale"] == "auto":
                    vauto[k] = now_iso(t)
                    evs.append(("voltage_scale", "%s reads %d: taken as 0.1 V units (%.1f V). RFC 1628 says 1 V units "
                                "- deviation. Change it under Unit settings if wrong." % (
                                    "upsOutputVoltage" if k == "outV" else "upsInputVoltage", raw, raw / 10.0)))
                d[k + "_V"] = volts(raw, k, unit, vauto)
            al = self._alarms()
            d["alarm_ids"] = al
            st, swhy = classify(d, al, unit)
            d["state"], d["state_why"] = st, swhy
        if ok:
            if self.mod_state == "lost":
                evs.append(("module_back", "Module answers SNMP again after %.0f s without answer" % (t - self.lost_at)))
            up = d.get("up")
            if isinstance(up, int) and self.last_up is not None:
                expect = self.last_up + (t - self.last_up_t) * 100
                if up < expect - 1500:
                    evs.append(("module_rebooted", "sysUpTime restarted (now %.0f s) - the module rebooted" % (up / 100)))
            if isinstance(up, int):
                self.last_up, self.last_up_t = up, t
            self.mod_state, self.fails = "up", 0
            st = d.get("state")
            vt = "%s V" % d.get("outV_V") + (" (raw %s)" % d.get("outV") if d.get("outV_V") != d.get("outV") else "")
            if st is not None and self.out_st is not None and st != self.out_st:
                evs.append(({"on": "output_on", "off": "output_off", "bypass": "output_bypass"}[st],
                            "Output %s - %s, %s" % (STATE_TXT[st], d.get("state_why"), vt)))
            elif st is not None and self.out_st is None and self.hist:
                evs.append(("output_state", "Output is %s - %s, %s" % (STATE_TXT[st], d.get("state_why"), vt)))
            if st is not None:
                self.out_st = st
                self.out_on = st == "on"
        else:
            self.fails += 1
            if self.fails >= 3 and self.mod_state != "lost":
                self.lost_at = t - 2 * self.a.poll
                self.mod_state = "lost"
                self.out_on = self.out_st = None
                evs.append(("module_lost", "Module stopped answering SNMP (3 polls in a row); ping %s" % (
                    {True: "still answers", False: "no answer either (no power / no network)", None: "n/a"}[self.ping])))
        sample = dict(t=t, ok=ok, ms=round(ms, 1) if ms else None, ping=self.ping, module=self.mod_state,
                      on=self.out_on if ok else None, st=d.get("state") if ok else None,
                      **{k: d.get(k) for k in POLL_KEYS + DERIVED})
        self.live = sample
        self.hist.append(sample)
        for kind, text in evs:
            self.event(kind, text)
        step = "%s#%d" % (self.cur["id"], self.cur["att"]["n"]) if self.cur else ""
        cell = lambda v: "" if v is None else (" ".join(map(str, v)) if isinstance(v, list) else v)     # noqa: E731
        with self.lock:
            self.poll_w.writerow([now_iso(t), "%.2f" % t, int(ok), sample["ms"] or "", {True: 1, False: 0, None: ""}[self.ping],
                                  self.mod_state] + [cell(d.get(k)) for k in POLL_KEYS + DERIVED]
                                 + [step, "; ".join(x[0] for x in evs)])
            self.poll_f.flush()
        self._new_traps()

    def _new_traps(self):
        if not self.listener:
            return
        new = self.listener.traps[self.seen_traps:]
        self.seen_traps += len(new)
        for tr in new:
            rec = dict(t=tr["time"], time=now_iso(tr["time"]), id=tr["id"], name=TRAP_NAME.get(tr["id"], "?"),
                       src=tr.get("src"), form=tr.get("form"), kind=tr.get("kind"), enterprise=tr.get("enterprise", ""),
                       generic=tr.get("generic"), specific=tr.get("specific"), community=tr.get("community"),
                       vbs=[[o, str(v)] for o, _, v in tr.get("vbs", [])])
            if self.cur:
                rec["step"] = self.cur["id"]
            with self.lock:
                self.s["traps"].append(rec)
            alarm = next((v for o, v in rec["vbs"] if o.startswith(R + ".6.2.1.2.")), "")
            nm = ""
            if alarm:
                try:
                    nm = " " + cat.ALARM_NAME.get(int(str(alarm).rsplit(".", 1)[-1]), alarm)
                except ValueError:
                    nm = " " + alarm
            self.event("trap", "Trap %s %s%s from %s (%s)" % (rec["id"], rec["name"], nm, rec["src"], rec["form"]),
                       trap=rec["id"])

    # ------------------------------------------------------------ steps
    def _new_attempt(self, sid):
        st = self.s["steps"].setdefault(sid, {"attempts": [], "override": None, "na": None})
        att = {"n": len(st["attempts"]) + 1, "started": time.time(), "start_time": now_iso(), "ended": None,
               "phase": "running", "cmds": [], "events": [], "answers": {}, "notes": "", "evidence": {},
               "verdict": None, "why": "", "pre": dict(self.live), "precondition_ok": None, "unit": self.unit()}
        st["attempts"].append(att)
        st["na"] = None
        self.cur = {"id": sid, "att": att}
        return att

    def start(self, sid, body):
        step = STEP[sid]
        with self.lock:
            if self.cur and self.cur["att"]["phase"] in ("running", "sending", "watching", "waiting"):
                return {"error": "Step %s is still running - finish or stop it first." % self.cur["id"]}
            if self.cur and self.cur["att"]["phase"] == "questions":      # left without answers
                old = self.cur["att"]
                old["ended"] = time.time()
                old["evidence"] = self._evidence(STEP[self.cur["id"]], old)
                self._finish(old, "INCONCLUSIVE", "Left without operator answers (another step was started).")
            self.stop_watch, self.done_flag = False, False
            att = self._new_attempt(sid)
        self.event("step_start", "Step %s attempt %d started: %s" % (sid, att["n"], step["title"]))
        fn = {"info": self._run_info, "readonly": self._run_readonly, "control": self._run_control,
              "trap": self._run_trap, "power": self._run_trap}[step["kind"]]
        threading.Thread(target=self._guard, args=(fn, step, att, body), daemon=True).start()
        return {"ok": True}

    def _guard(self, fn, step, att, body):
        try:
            fn(step, att, body)
        except Exception as e:
            traceback.print_exc()
            self.event("error", "Step %s failed to run: %s" % (step["id"], e))
            if step["kind"] in ("info", "readonly") or not att["cmds"]:
                self._finish(att, "CHECK", "The app could not run this step: %s. Retry it." % e)
            else:
                att["phase"] = "questions"        # a command went out: still record what the operator saw
        self.save()

    def _run_info(self, step, att, body):
        with self.lock:
            self.s["meta"].update({k: v for k, v in (body.get("meta") or {}).items() if k in self.s["meta"]})
        ident = {}
        for k, o in IDENT:
            r = self.cmd.get(o, retries=2)
            ident[k] = r.val if not r.err else "<%s>" % r.err
        ok = not str(ident.get("agent", "")).startswith("<")
        ident.update(host=self.a.host, community=self.a.community, pi=self.me, trap_receiver=bool(self.listener),
                     checked=now_iso())
        with self.lock:
            self.s["conn"] = ident
        att["evidence"] = ident
        self.event("connection", "Connection check: %s, agent %s, model %s" % (
            "SNMP OK" if ok else "NO SNMP ANSWER", ident.get("agent"), ident.get("model")))
        if not ok:
            v, why = "FAIL", ("No SNMP answer from %s with community '%s'. Check the module's community manager "
                             "address = %s, and the IP / community (run.sh setup)." % (self.a.host, self.a.community, self.me))
        else:
            fw = ident.get("agent") == cat.FW_VERSION
            notes = []
            if not fw:
                notes.append("agent %s, the plan was written for %s" % (ident.get("agent"), cat.FW_VERSION))
            if not self.s["meta"].get("receiver_set"):
                notes.append("trap receiver on the module not confirmed")
            if not self.listener:
                notes.append("trap receiver on this machine is not running")
            v = "PASS" if not notes else "PARTIAL"
            why = "SNMP answers: %s, agent %s, '%s'.%s" % (ident.get("model"), ident.get("agent"), ident.get("sysName"),
                                                           (" Note: " + "; ".join(notes)) if notes else "")
        self._finish(att, v, why)

    def _run_readonly(self, step, att, body):
        att["phase"] = "running"
        out = self.dir / ("readonly_%d" % att["n"])
        a = SimpleNamespace(host=self.a.host, port=self.a.port, community=self.a.community, v2c=False, bind=self.a.bind,
                            timeout=2.5, expect_fw=cat.FW_VERSION, only=list(step.get("only", [])),
                            writes=bool(step.get("writes")), control=False, traps=False,
                            ro_community=self.a.ro_community, out=str(out), time_scale=1.0, yes=True, psd_watch=60,
                            poll=1.0, ask_frame=False, allow_battery=False, trap_bind=None, trap_port=0)
        buf = io.StringIO()
        old = sys.stdout
        sys.stdout = buf
        try:
            ctx = ft.run(a)
        finally:
            sys.stdout = old
        rows = [{k: r.get(k) for k in ("id", "name", "result", "detail", "value")} for r in ctx.results]
        att["rows"] = rows
        cnt = collections.Counter(r["result"] for r in rows)
        att["evidence"] = {"counts": dict(cnt), "folder": out.name}
        fails = [r["id"] for r in rows if r["result"] == "FAIL"]
        parts = [r["id"] for r in rows if r["result"] == "PARTIAL"]
        v = "FAIL" if fails or not rows or rows[0]["result"] == "FAIL" else ("PARTIAL" if parts else "PASS")
        why = "%d checks: %s.%s%s" % (len(rows), ", ".join("%s %d" % kv for kv in sorted(cnt.items())),
                                      (" Failed: " + ", ".join(fails[:20])) if fails else "",
                                      (" Partial: " + ", ".join(parts)) if parts else
                                      (" KNOWN = served, but a defect already logged (spec section 7)." if cnt.get("KNOWN") else ""))
        self._finish(att, v, why)

    def _send(self, att, c, label=None):
        val = c["value"]
        t = time.time()
        r = self.cmd.set(c["oid"], val)
        rb = self.cmd.get(c["oid"], retries=1)
        rec = dict(t=t, time=now_iso(t), oid=c["oid"], value=_vtxt(val), label=label or c.get("label"),
                   reply=r.err or "noError", ms=round(r.ms or 0, 1), readback=None if rb.err else _vtxt(rb.val),
                   readback_err=rb.err)
        att["cmds"].append(rec)
        self.event("snmp_set", "SET %s -> %s in %.0f ms; read-back %s" % (
            rec["label"], rec["reply"], rec["ms"], rec["readback"] if rec["readback"] is not None else "<%s>" % rb.err),
            oid=c["oid"], value=rec["value"], reply=rec["reply"])
        return rec

    def _run_control(self, step, att, body):
        pre = att["pre"]
        if step.get("pre"):
            want_on = step["pre"] == "on"
            att["precondition_ok"] = pre.get("on") is want_on
        att["phase"] = "sending"
        t_first = time.time()
        for i, c in enumerate(step["cmds"]):
            while time.time() < t_first + c["at"] and not self.stop_watch:
                time.sleep(0.2)
            if self.stop_watch and i > 0:
                self.event("note", "Stopped before sending '%s'" % c["label"])
                break
            rec = self._send(att, c)
            if i == 0:
                t_first = rec["t"]
                att["watch_until"] = t_first + step["watch"]
                att["phase"] = "watching"
            if step["effect"] == "reject" and rec["reply"] == "noError":
                self.event("safety", "Out-of-range value was ACCEPTED - sending cancel 8.2 = -1 now")
                self._send(att, {"oid": R + ".8.2.0", "value": -1}, "safety cancel upsShutdownAfterDelay = -1")
        att["phase"] = "watching"
        att["t0"] = t_first
        while time.time() < att["watch_until"] and not self.stop_watch:
            ev = self._evidence(step, att)
            if self._effect_complete(step, ev, att):
                att["watch_until"] = min(att["watch_until"], time.time() + 3)
            time.sleep(0.5)
        att["evidence"] = self._evidence(step, att)
        if step["effect"] in ("off", "offon") and not att["evidence"].get("off_t") and att["cmds"] and \
                att["cmds"][0]["reply"] == "noError" and step["cmds"][0]["oid"] == R + ".8.2.0":
            self.event("safety", "No shutdown seen - sending cancel 8.2 = -1 so it cannot fire later")
            self._send(att, {"oid": R + ".8.2.0", "value": -1}, "safety cancel upsShutdownAfterDelay = -1")
        att["phase"] = "questions"
        self.event("step_watch_end", "Step %s: watch ended, waiting for operator answers" % step["id"])

    def _effect_complete(self, step, ev, att):
        e, now = step["effect"], time.time()
        if e == "off":
            return bool(ev.get("off_t")) and now > att["t0"] + ev["off_dt"] + 10
        if e == "on":
            return bool(ev.get("on_t")) and now > att["t0"] + ev["on_dt"] + 10
        if e == "offon":
            return bool(ev.get("back_t")) and now > ev["back_t"] + 10
        return False

    def _evidence(self, step, att):
        t0 = att.get("t0") or att["started"]
        t1 = att.get("ended") or time.time()
        samples = [h for h in list(self.hist) if t0 - 0.01 <= h["t"] <= t1]
        ev = {"window_s": round(t1 - t0, 1), "samples": len(samples), "answered": sum(1 for h in samples if h["ok"])}
        pre_on = att["pre"].get("on")
        pre_st = att["pre"].get("st")
        ev["pre_output"] = {"on": "ON", "off": "OFF", "bypass": "BYPASS"}.get(pre_st) or             {True: "ON", False: "OFF", None: "unknown"}[pre_on]
        off_t = on_t = back_t = byp_t = None
        lost = [h for h in samples if not h["ok"]]
        states = collections.Counter(h.get("st") or "?" for h in samples if h["ok"])
        for h in samples:
            if h["ok"] and h["on"] is False and off_t is None:
                off_t = h["t"]                      # inverter no longer supplies the load: off or bypass
            if h["ok"] and h.get("st") == "bypass" and byp_t is None:
                byp_t = h["t"]
            if h["ok"] and h["on"] is True and on_t is None and (pre_on is False or off_t is not None or
                                                                   step.get("effect") == "on"):
                on_t = h["t"]
            if off_t is not None and h["ok"] and h["on"] is True and back_t is None and h["t"] > off_t:
                back_t = h["t"]
        if step.get("effect") in ("off", "offon") and off_t is None and lost:
            ev["off_by_loss"] = True              # module went away: output state unknown, operator decides
        if step.get("effect") == "on" and pre_on is True:
            on_t = None
        if byp_t and step.get("effect") in ("off", "offon"):     # a turn-on step starting on bypass is its precondition
            ev["bypass_dt"] = round(byp_t - t0, 1)
        ev["states_seen"] = ", ".join("%s %d" % (k, n) for k, n in states.most_common())
        whys = [h.get("state_why") for h in samples if h["ok"] and h.get("state_why")]
        if whys:
            ev["state_signals"] = "; ".join(sorted(set(whys))[:4])
        vs = [h.get("outV_V") for h in samples if h["ok"] and h.get("outV_V") is not None]
        if vs:
            ev["outV_range"] = "%s..%s V" % (min(vs), max(vs))
        ev.update(off_t=off_t, on_t=on_t, back_t=back_t,
                  off_dt=round(off_t - t0, 1) if off_t else None, on_dt=round(on_t - t0, 1) if on_t else None,
                  back_dt=round(back_t - t0, 1) if back_t else None,
                  lost_s=round(len(lost) * self.a.poll, 0),
                  stayed_on=bool(samples) and all(h["on"] is True for h in samples if h["ok"]) and not lost)
        kinds = [e["kind"] for e in att["events"]]
        ev["module_lost"] = "module_lost" in kinds
        ev["module_back"] = "module_back" in kinds
        ev["module_rebooted"] = "module_rebooted" in kinds
        tr = [x for x in self.s["traps"] if x["t"] >= att["started"] - 0.5 and x["t"] <= t1 + 0.5]
        ev["traps"] = ["%s %s" % (x["id"], x["name"]) for x in tr]
        ev["trap_ids"] = sorted({x["id"] for x in tr})
        okv = [h for h in samples if h["ok"] and isinstance(h.get("outTraps"), int)]
        pre_tr = att["pre"].get("outTraps")
        if okv and isinstance(pre_tr, int):
            ev["outTraps_delta"] = okv[-1]["outTraps"] - pre_tr
        tests = [h.get("test") for h in samples if h["ok"]]
        ev["test_summary"] = sorted({x for x in tests if x is not None})
        return ev

    def _run_trap(self, step, att, body):
        att["phase"] = "waiting"
        att["t0"] = time.time()
        expect = set(step.get("expect_traps", []))
        hard_end = att["t0"] + 1800
        while not self.done_flag and not self.stop_watch and time.time() < hard_end:
            time.sleep(0.3)
        att["done_at"] = time.time()
        att["watch_until"] = time.time() + step.get("post_wait", 60)
        att["phase"] = "watching"
        while time.time() < att["watch_until"] and not self.stop_watch:
            ev = self._evidence(step, att)
            got = set(ev["trap_ids"])
            if step["kind"] == "power":
                if (ev["module_back"] or (not ev["module_lost"] and self.mod_state == "up")) and \
                        (("T-1" in got) or not ev["module_lost"]) and time.time() > att["done_at"] + 15:
                    break
            elif expect and expect <= got:
                if step["id"] != "T-1" or self.mod_state == "up":
                    att["watch_until"] = min(att["watch_until"], time.time() + 4)
            time.sleep(0.5)
        att["evidence"] = self._evidence(step, att)
        att["phase"] = "questions"
        self.event("step_watch_end", "Step %s: waiting ended" % step["id"])

    def _finish(self, att, verdict, why):
        with self.lock:
            att["verdict"], att["why"], att["phase"], att["ended"] = verdict, why, "done", time.time()
            att["end_time"] = now_iso()
            sid = self.cur["id"] if self.cur else "?"
            self.cur = None
        self.event("verdict", "Step %s attempt %d: %s - %s" % (sid, att["n"], verdict, why), step=sid, verdict=verdict)

    def answer(self, sid, body):
        with self.lock:
            if not self.cur or self.cur["id"] != sid or self.cur["att"]["phase"] != "questions":
                return {"error": "Step %s is not waiting for answers." % sid}
            att = self.cur["att"]
            att["answers"] = body.get("answers") or {}
            att["notes"] = body.get("notes", "")
            att["ended"] = time.time()
            att["evidence"] = self._evidence(STEP[sid], att)
        self.event("operator", "Operator answers for %s: %s%s" % (sid, ", ".join("%s=%s" % kv for kv in att["answers"].items()),
                                                                  ("; notes: " + att["notes"]) if att["notes"] else ""))
        v, why = judge(STEP[sid], att, self.s)
        self._finish(att, v, why)
        return {"ok": True, "verdict": v, "why": why}

    def control(self, body):
        act = body.get("action")
        if act == "stop":
            self.stop_watch = True
            return {"ok": True}
        if act == "done":
            self.done_flag = True
            self.event("operator", "Operator: action done")
            return {"ok": True}
        if act in ("na", "skip"):
            sid = body.get("step")
            with self.lock:
                st = self.s["steps"].setdefault(sid, {"attempts": [], "override": None, "na": None})
                st["na"] = {"kind": act, "reason": body.get("reason", ""), "time": now_iso()}
            self.event("step_" + act, "Step %s marked %s: %s" % (sid, "N/A" if act == "na" else "skipped",
                                                                   body.get("reason", "")), step=sid)
            return {"ok": True}
        if act == "override":
            sid = body.get("step")
            with self.lock:
                st = self.s["steps"].setdefault(sid, {"attempts": [], "override": None, "na": None})
                st["override"] = {"verdict": body.get("verdict"), "reason": body.get("reason", ""), "time": now_iso()} \
                    if body.get("verdict") else None
            self.event("override", "Step %s verdict set by operator to %s: %s" % (sid, body.get("verdict"), body.get("reason", "")),
                       step=sid)
            return {"ok": True}
        if act == "meta":
            with self.lock:
                before = self.unit()
                self.s["meta"].update({k: v for k, v in (body.get("meta") or {}).items() if k in self.s["meta"]})
                after = self.unit()
                if after["vscale"] != "auto" or body.get("reset_auto"):
                    self.s["vscale_auto"] = {}
            self._sync_demo()
            ch = ["%s %s -> %s" % (k, before[k], after[k]) for k in after if before[k] != after[k]]
            if ch:
                self.event("settings", "Unit settings changed: " + ", ".join(ch))
            self.save()
            return {"ok": True}
        if act == "read_oids":
            return self.read_oids(body.get("mode", "catalog"))
        if act == "new_session":
            return self.new_session(bool(body.get("keep", True)))
        if act == "restore":
            what = body.get("what")
            c = {"cancel": {"oid": R + ".8.2.0", "value": -1, "label": "restore: upsShutdownAfterDelay = -1 (cancel)"},
                 "startup": {"oid": R + ".8.3.0", "value": 1, "label": "restore: upsStartupAfterDelay = 1"},
                 "ppc_on": {"oid": cat.PPC + ".6.2.6.0", "value": 2, "label": "restore: PPC upsSmartControlUpsOn = 2"},
                 "autorestart": {"oid": R + ".8.5.0", "value": 1, "label": "restore: upsAutoRestart = 1"}}.get(what)
            if not c:
                return {"error": "unknown restore"}
            dummy = {"cmds": [], "events": []}
            rec = self._send(dummy, c, c["label"])
            with self.lock:
                self.s["restores"].append(rec)
            self.save()
            return {"ok": True, "reply": rec["reply"]}
        if act == "demo" and self.demo:
            self.demo.action(body.get("what"))
            self.event("demo", "Demo: %s" % body.get("what"))
            return {"ok": True}
        if act == "close":
            with self.lock:
                self.s["closed"] = True
            self.save()
            return {"ok": True}
        return {"error": "unknown action"}

    # ------------------------------------------------------------ every OID, for the "All OIDs" page
    def read_oids(self, mode):
        """mode 'catalog': GET each of the catalogued objects (+ the alarm table rows); 'walk': GETNEXT through the
        whole agent from 1.3.6.1 and show everything it serves, in the catalogue or not. Runs in the background."""
        with self.lock:
            if self.oid_job["running"]:
                return {"error": "A read is already running."}
            prev = {r["oid"]: r.get("value") for r in self.oid_job["rows"]}
            self.oid_job.update(running=True, done=0, total=len(cat.O) if mode == "catalog" else 0, mode=mode,
                                rows=[], prev=prev, started=time.time(), error="")
        threading.Thread(target=self._read_oids, args=(mode,), daemon=True).start()
        return {"ok": True}

    def _row(self, oid, r, o=None):
        o = o or CAT_BY_OID.get(oid) or CAT_BY_OID.get(oid.rsplit(".", 1)[0] + ".0") or {}
        val = None if r.err else _vtxt(r.val) if isinstance(r.val, tuple) else r.val
        row = {"oid": oid, "name": o.get("name") or _dyn_name(oid), "group": o.get("group", ""), "access": o.get("access", ""),
               "units": o.get("units", ""), "values": o.get("values", ""), "note": o.get("note", ""),
               "in_catalog": bool(o), "type": ft.TAGS.get(r.tag, r.tag) if r.tag is not None else "", "value": val,
               "err": r.err or "", "ms": round(r.ms or 0, 1)}
        if isinstance(val, int) and oid in VOLT_OIDS:
            row["scaled"] = "%.1f V" % (val * (0.1 if val > 400 else 1.0)) + (" (raw is 0.1 V units)" if val > 400 else "")
        if isinstance(val, int):
            if oid == R + ".4.1.0":
                row["scaled"] = SRC.get(val, "?")
            elif oid == cat.PPC + ".4.1.1.0":
                row["scaled"] = PPC_ST.get(val, "?")
            elif oid == R + ".2.1.0":
                row["scaled"] = {1: "unknown", 2: "normal", 3: "low", 4: "depleted"}.get(val, "?")
        if isinstance(val, str) and val.startswith(cat.WELL_KNOWN + "."):
            try:
                row["scaled"] = cat.ALARM_NAME.get(int(val.rsplit(".", 1)[-1]), "")
            except ValueError:
                pass
        return row

    def _read_oids(self, mode):
        c = Client(self.a.host, self.a.port, self.a.community, False, 1.2, 0, self.a.bind)
        rows, timeouts = [], 0
        try:
            if mode == "catalog":
                for o in cat.O:
                    r = c.get(o["oid"])
                    rows.append(self._row(o["oid"], r, o))
                    timeouts = timeouts + 1 if r.err == "timeout" else 0
                    self.oid_job["done"] = len(rows)
                    self.oid_job["rows"] = list(rows)
                    if timeouts >= 5:
                        self.oid_job["error"] = "Stopped: 5 timeouts in a row (module not answering)."
                        break
                cur = R + ".6.2"
                for _ in range(80):                                   # alarm table rows (come and go)
                    r = c.next(cur)
                    if r.err or not r.oid.startswith(R + ".6.2."):
                        break
                    if r.oid not in CAT_BY_OID:                       # catalogued rows are read above
                        rows.append(self._row(r.oid, r))
                    cur = r.oid
            else:
                cur = "1.3.6.1"
                for _ in range(3000):
                    r = c.next(cur)
                    if r.err == "timeout":
                        timeouts += 1
                        if timeouts >= 3:
                            self.oid_job["error"] = "Stopped: module not answering."
                            break
                        continue
                    if r.err or not r.oid or r.oid == cur:
                        break
                    timeouts = 0
                    rows.append(self._row(r.oid, r))
                    cur = r.oid
                    self.oid_job["done"] = len(rows)
                    if len(rows) % 10 == 0:
                        self.oid_job["rows"] = list(rows)
        except Exception as e:
            traceback.print_exc()
            self.oid_job["error"] = str(e)
        finally:
            try:
                c.sock.close()
            except (AttributeError, OSError):
                pass
        prev = self.oid_job.get("prev", {})
        for r in rows:
            r["changed"] = r["oid"] in prev and prev[r["oid"]] != r["value"]
        t = time.time()
        fn = "oids_%s_%s.csv" % (mode, datetime.datetime.fromtimestamp(t).strftime("%H%M%S"))
        try:
            with open(self.dir / fn, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["oid", "name", "group", "access", "type", "value", "meaning", "error", "ms", "in_catalog"])
                for r in rows:
                    w.writerow([r["oid"], r["name"], r["group"], r["access"], r["type"], r["value"], r.get("scaled", ""),
                                r["err"], r["ms"], int(r["in_catalog"])])
        except OSError as e:
            print("oid csv not written:", e)
        ok = sum(1 for r in rows if not r["err"])
        with self.lock:
            self.oid_job.update(running=False, rows=rows, time=t, file=fn)
            self.s.setdefault("oid_snaps", []).append({"time": now_iso(t), "mode": mode, "file": fn, "n": len(rows), "ok": ok,
                                                       "values": {r["oid"]: r["value"] for r in rows}})
            self.s["oid_snaps"] = self.s["oid_snaps"][-5:]
        self.event("oid_read", "All-OID read (%s): %d objects, %d answered, %d errors -> %s%s" % (
            mode, len(rows), ok, len(rows) - ok, fn, ("; " + self.oid_job["error"]) if self.oid_job.get("error") else ""))

    def oids(self):
        j = self.oid_job
        return {"running": j["running"], "done": j["done"], "total": j["total"], "mode": j["mode"], "time": j["time"],
                "error": j.get("error", ""), "file": j.get("file", ""), "rows": j["rows"],
                "s2": {r["id"]: r["result"] for r in _rows_of(self.s, "S-2").values()},
                "cat_index": {o["oid"]: i for i, o in enumerate(cat.O, 1)}}

    # ------------------------------------------------------------ state for the page
    def state(self):
        with self.lock:
            hist = [[round(h["t"], 1), h.get("outV_V") if h["ok"] else None, 1 if h["ok"] else 0,
                     h.get("inV_V") if h["ok"] else None, h.get("st") or ""]
                    for h in list(self.hist)[-900:]]
            cur = None
            if self.cur:
                att = self.cur["att"]
                cur = {"id": self.cur["id"], "n": att["n"], "phase": att["phase"], "cmds": att["cmds"],
                       "events": att["events"][-30:], "watch_left": round(att.get("watch_until", 0) - time.time(), 0)
                       if att.get("watch_until") else None, "t0": att.get("t0"), "started": att["started"],
                       "evidence": self._evidence(STEP[self.cur["id"]], att) if att["phase"] != "running" or
                       STEP[self.cur["id"]]["kind"] == "control" else {}}
            plan = []
            for s in PLAN:
                st = self.s["steps"].get(s["id"], {})
                plan.append({"id": s["id"], "status": step_status(st), "attempts": st.get("attempts", [])[-5:],
                             "na": st.get("na"), "override": st.get("override")})
            lv = dict(self.live)
            lv["srcName"] = SRC.get(lv.get("src"), lv.get("src"))
            lv["ppcName"] = PPC_ST.get(lv.get("ppc"), lv.get("ppc"))
            lv["alarmNames"] = [cat.ALARM_NAME.get(x, str(x)).replace("upsAlarm", "") for x in (lv.get("alarm_ids") or [])]
            return {"live": lv, "module": self.mod_state, "hist": hist, "now": time.time(),
                    "traps": self.s["traps"][-40:], "events": self.s["events"][-60:], "plan": plan, "cur": cur,
                    "meta": self.s["meta"], "conn": self.s["conn"], "demo": bool(self.demo), "demo_kind": self.a.demo or "", "pi": self.me,
                    "host": self.a.host, "community": self.a.community, "trap_err": self.trap_err,
                    "trap_port": self.a.trap_port, "session": self.dir.name, "restores": self.s["restores"][-5:],
                    "unit": self.unit(), "vscale_auto": self.s.get("vscale_auto", {}), "poll_skip": sorted(self.poll_skip),
                    "oid_job": {k: self.oid_job.get(k) for k in ("running", "done", "total", "mode", "time")}}


def ft_source_ip(host):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, 161))
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def step_status(st):
    if not st:
        return "todo"
    if st.get("override"):
        return st["override"]["verdict"]
    if st.get("na") and (not st.get("attempts") or st["na"]["time"] >= st["attempts"][-1].get("end_time", "")):
        return "N/A" if st["na"]["kind"] == "na" else "SKIPPED"
    if st.get("attempts"):
        a = st["attempts"][-1]
        return a["verdict"] or "running"
    return "todo"


# ====================================================================== verdicts
def judge(step, att, s):
    ev, ans = att["evidence"], att["answers"]
    k = step["kind"]
    if k in ("info", "readonly"):
        return att.get("verdict") or "CHECK", att.get("why") or "No automatic result."
    if k in ("trap", "power"):
        return judge_trap(step, att, ev, ans, s)
    eff = step["effect"]
    c0 = att["cmds"][0] if att["cmds"] else None
    if not c0:
        return "FAIL", "No command was sent."
    reply, ms = c0["reply"], c0["ms"]
    rtxt = "SNMP reply %s (%.0f ms)" % (reply, ms)
    good = reply == "noError"
    op = lambda key: ans.get(key)          # noqa: E731
    notes = []
    if att.get("precondition_ok") is False:
        notes.append("precondition not met: output was %s at the start" % ev.get("pre_output"))
    if eff == "none":
        rb = c0.get("readback")
        if not good:
            return "FAIL", "%s - command rejected." % rtxt
        if step.get("rb") is not None and str(rb) != str(step["rb"]):
            return "PARTIAL", "%s, but read-back is %s (expected %s): the value is not kept." % (rtxt, rb, step["rb"])
        return "PASS", "%s, read-back %s. No output effect expected%s." % (
            rtxt, rb, "" if op("visible") != "yes" else " (operator saw something happen - see notes)")
    if eff == "reject":
        if reply in ("badValue", "wrongValue", "inconsistentValue"):
            return "PASS", "Out-of-range value rejected: %s." % rtxt
        return "FAIL", "Out-of-range value ACCEPTED (%s); a cancel was sent straight after." % rtxt
    if eff == "test":
        tr = "T-5" in ev.get("trap_ids", [])
        summ = ev.get("test_summary")
        ran = tr or any(x in (1, 2, 3, 5) for x in summ or [])
        if ran:
            return ("PASS" if good else "PARTIAL"), "%s; test ran (upsTestResultsSummary %s%s)." % (
                rtxt, summ, ", upsTrapTestCompleted received" if tr else "")
        return "FAIL", "%s, but no test ran: upsTestResultsSummary stayed %s, no upsTrapTestCompleted.%s" % (
            rtxt, summ, " (no battery fitted)" if s["meta"].get("battery") == "no" else "")
    tol = max(5.0, 0.25 * step["delay"]) + 2
    lost = " Module stopped answering for %.0f s%s." % (ev["lost_s"], " and rebooted" if ev.get("module_rebooted") else "") \
        if ev.get("module_lost") else ""
    unit = att.get("unit") or unit_cfg(s["meta"])
    has_byp = unit["bypass"] == "yes"
    if eff in ("off", "offon"):
        saw = ev.get("off_dt")
        op_off = op("out_off")
        op_byp = op("load_bypass")
        off = saw is not None or op_off == "yes"
        if saw is None and op_off == "yes" and ev.get("stayed_on") and not ev.get("module_lost"):
            return "CHECK", ("%s. Operator says the %s turned off, but SNMP read it ON for all %d polls of the "
                             "%.0f s watch (module answering throughout; signals: %s) - check the load and the readings.%s") % (
                rtxt, "inverter" if has_byp else "output", ev["answered"], ev["window_s"], ev.get("state_signals", "-"),
                " If the load went to bypass, the module did not report it in upsOutputSource, upsBaseOutputStatus "
                "or the alarm table - a reporting defect." if has_byp else "")
        if not off:
            if op_off == "unsure" and ev.get("off_by_loss"):
                return "CHECK", "%s; module went silent so the output state was not seen, operator unsure.%s" % (rtxt, lost)
            v = "FAIL"
            why = "%s, but the output stayed ON for the whole %.0f s watch%s.%s" % (
                rtxt, ev["window_s"], " (operator confirms)" if op_off == "no" else "", lost)
            return v, why + (" " + "; ".join(notes) if notes else "")
        exp_off = 0 if eff == "offon" else step["delay"]        # a reboot turns the output off at once
        if saw is not None:
            when = "off after %.1f s (expected %s)" % (saw, "at once" if eff == "offon" else "%d s" % exp_off)
        else:
            when = "turned off - seen by the operator, not by SNMP%s" % (
                " (module silent)" if ev.get("module_lost") else "")
        v = "PASS" if good else "PARTIAL"
        why = "%s; %s %s." % (rtxt, "inverter" if has_byp else "output", when)
        if saw is not None and abs(saw - exp_off) > tol:
            v, why = "PARTIAL", why + " Timing outside +/-%.0f s." % tol
        bdt = ev.get("bypass_dt")
        if has_byp and bdt is not None:
            why += (" Load transferred to BYPASS at +%.1f s: the inverter is off but the load stays powered from the "
                    "input (the DSP requests bypass whenever the inverter stops). RFC 1628 expects the output off; "
                    "this is the expected behaviour of a bypass unit.%s") % (
                bdt, " Operator says the load dropped - check." if op_byp == "no, load dropped" else "")
            if op_byp == "no, load dropped":
                v = "CHECK"
        elif has_byp and op_byp == "yes, on bypass":
            v = "PARTIAL" if v == "PASS" else v
            why += (" Operator: the load went to bypass, but SNMP never reported bypass (states seen: %s) - "
                    "upsOutputSource / upsBaseOutputStatus / upsAlarmOnBypass do not show the transfer." % ev.get("states_seen"))
        elif not has_byp and "bypass" in (ev.get("state_signals") or "").lower():
            why += " The module reported bypass although this unit has no bypass fitted: counted as output OFF."
        if unit["bypass"] == "unset":
            why += " (Unit type bypass / no bypass not set under Unit settings.)"
        if eff == "offon":
            back = ev.get("back_dt") is not None or op("out_back") == "yes"
            if back:
                bd = ev.get("back_dt")
                why += " Back on %s." % ("after %.1f s (expected %d s)" % (bd, step["delay"]) if bd is not None else "(operator)")
                if bd is not None and abs(bd - step["delay"]) > tol:
                    v, why = "PARTIAL", why + " Return timing outside +/-%.0f s." % tol
            else:
                v, why = "PARTIAL" if v == "PASS" else v, why + " Output did NOT come back on by itself."
        if not good:
            why += " The function works but the SNMP reply reports an error."
        if saw is not None and op_off == "no":
            v, why = "CHECK", why + " Operator says the output did not turn off - check."
        if op("unit_off") == "yes":
            why += " Operator: the whole UPS / module lost power."
        return v, why + lost + (" " + "; ".join(notes) if notes else "")
    if eff == "on":
        if ev.get("pre_output") == "ON":
            return "INCONCLUSIVE", "%s; output was already ON before the command, so turning on could not be shown." % rtxt
        saw = ev.get("on_dt")
        on = saw is not None or op("out_on") == "yes"
        if saw is None and op("out_on") == "yes" and not ev.get("module_lost") and ev.get("answered"):
            return "CHECK", ("%s. Operator says the output turned on, but SNMP never read it ON in %d polls - check."
                             % (rtxt, ev["answered"]))
        if not on:
            return "FAIL", "%s, but the output stayed OFF for %.0f s.%s" % (rtxt, ev["window_s"], lost)
        v = "PASS" if good else "PARTIAL"
        why = "%s; output on %s%s." % (rtxt, "after %.1f s (expected %d s)" % (saw, step["delay"]) if saw is not None else "(operator)",
                                       " - from bypass back to the inverter" if ev.get("pre_output") == "BYPASS" else "")
        if saw is not None and abs(saw - step["delay"]) > tol:
            v, why = "PARTIAL", why + " Timing outside +/-%.0f s." % tol
        if not good:
            why += " The function works but the SNMP reply reports an error."
        return v, why + lost
    if eff == "stay_on":
        cancel = att["cmds"][1] if len(att["cmds"]) > 1 else None
        if not cancel:
            return "INCONCLUSIVE", "Cancel was not sent."
        stayed = ev.get("stayed_on") and op("out_stayed") != "no"
        c2 = step_status(s["steps"].get("C-2", {}))
        if not stayed:
            return "FAIL", "Arm %s, cancel %s, but the output turned OFF - the cancel did not work.%s" % (
                c0["reply"], cancel["reply"], lost)
        if c2 not in ("PASS", "PARTIAL"):
            return "INCONCLUSIVE", ("Arm %s, cancel %s, output stayed on - but C-2 never showed a delayed shutdown "
                                    "working (C-2: %s), so this does not prove the cancel.") % (c0["reply"], cancel["reply"], c2)
        return ("PASS" if cancel["reply"] == "noError" else "PARTIAL"), \
            "Arm %s, cancel %s (read-back %s); output stayed ON for %.0f s, past the 60 s point." % (
                c0["reply"], cancel["reply"], cancel.get("readback"), ev["window_s"])
    return "CHECK", "No rule for this step."


def judge_trap(step, att, ev, ans, s):
    got = ev.get("trap_ids", [])
    exp = step.get("expect_traps", [])
    delta = ev.get("outTraps_delta")
    dtxt = "" if delta is None else " Module snmpOutTraps %+d." % delta
    if ans.get("did") == "no":
        return "INCONCLUSIVE", "Operator did not do the action."
    if step["kind"] == "power":
        batt = s["meta"].get("battery") == "yes"
        parts = []
        if ev.get("module_lost"):
            parts.append("module lost for about %.0f s" % ev["lost_s"])
        if ev.get("module_back"):
            parts.append("answered again")
        if ev.get("module_rebooted"):
            parts.append("sysUpTime restarted")
        parts.append("traps: %s" % (", ".join(ev.get("traps", [])) or "none"))
        txt = "; ".join(parts) + "." + dtxt
        if batt:
            need = {"T-4", "T-7"}
            if need <= set(got):
                return "PASS", "On battery and back: " + txt
            return "FAIL", "Expected T-4 and T-7. " + txt
        if ev.get("module_lost") and not ev.get("module_back"):
            return "FAIL", "Module did not come back within the wait. " + txt
        if ev.get("module_lost") and "T-1" in got:
            return "PASS", "No battery: UPS and module lost power and recovered, coldStart sent on return (an on-battery " \
                           "trap cannot be sent without a battery). " + txt
        if ev.get("module_lost"):
            return "PARTIAL", "Recovered, but no coldStart trap was received. " + txt
        return "CHECK", "The module never stopped answering - was AC really removed? " + txt
    missing = [x for x in exp if x not in got]
    if not missing:
        extra = [t for t in got if t not in exp]
        return "PASS", "Received %s.%s%s" % (", ".join(ev.get("traps", [])), dtxt,
                                             " Also: %s." % ", ".join(extra) if extra else "")
    if delta and delta > 0:
        return "FAIL", ("%s not received, but the module's snmpOutTraps went up by %d: it sent something that never "
                        "arrived here (receiver address / port / firewall).%s") % (", ".join(missing), delta,
                                                                                   " Received: " + ", ".join(ev["traps"]) if ev.get("traps") else "")
    return "FAIL", "%s not received; the module's trap counter did not rise either (not sent).%s%s" % (
        ", ".join(missing), dtxt, " Received: " + ", ".join(ev["traps"]) if ev.get("traps") else "")


# ====================================================================== report
VCOL = {"PASS": "#1e7d32", "PARTIAL": "#b26a00", "FAIL": "#b3261e", "CHECK": "#6a3fb5", "INCONCLUSIVE": "#5f6368",
        "N/A": "#5f6368", "SKIPPED": "#5f6368", "todo": "#9aa0a6", "running": "#1a73e8"}


def chip(v):
    return '<span class="chip" style="background:%s">%s</span>' % (VCOL.get(v, "#5f6368"), html.escape(v if v != "todo" else "NOT RUN"))


def load_poll(d):
    """Volts are the scaled ones (outV_V / inV_V); older files only have raw values: over 400 taken as 0.1 V."""
    rows = []
    files = sorted(d.glob("poll_v*.csv")) + [d / "poll.csv"]

    def num(r, k):
        x = r.get(k + "_V")
        if x not in ("", None):
            return float(x)
        x = r.get(k)
        if x in ("", None):
            return None
        x = int(x)
        return x / 10.0 if x > 400 else float(x)
    for p in files:
        if not p.exists():
            continue
        with open(p, newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                try:
                    rows.append(dict(t=float(r["epoch"]), ok=r["snmp_ok"] == "1", outV=num(r, "outV"), inV=num(r, "inV"),
                                     st=r.get("state") or ""))
                except (ValueError, KeyError, TypeError):
                    pass
    rows.sort(key=lambda r: r["t"])
    return rows


def svg_chart(poll, t0, t1, marks):
    pts = [p for p in poll if t0 <= p["t"] <= t1]
    W, H, L, B = 760, 170, 40, 24
    if t1 <= t0:
        t1 = t0 + 1
    ymax = max([260] + [p["outV"] for p in pts if p["outV"]] + [p["inV"] for p in pts if p["inV"]])
    x = lambda t: L + (t - t0) / (t1 - t0) * (W - L - 10)      # noqa: E731
    y = lambda v: 8 + (1 - v / ymax) * (H - B - 8)              # noqa: E731
    out = ['<svg viewBox="0 0 %d %d" width="100%%" class="chart">' % (W, H)]
    for v in (0, 120, 240):
        out.append('<line x1="%d" x2="%d" y1="%.1f" y2="%.1f" class="grid"/><text x="%d" y="%.1f" class="ax">%d V</text>'
                   % (L, W - 10, y(v), y(v), 2, y(v) + 3, v))
    for p in pts:
        if not p["ok"] or p.get("st") == "bypass":
            out.append('<rect x="%.1f" y="8" width="%.1f" height="%d" class="%s"/>' % (
                x(p["t"]) - 1, max(2, (W - L) / max(1, len(pts))), H - B - 8, "lost" if not p["ok"] else "byp"))
    for key, cls in (("inV", "lin"), ("outV", "lout")):
        seg, segs = [], []
        for p in pts:
            if p["ok"] and p[key] is not None:
                seg.append("%.1f,%.1f" % (x(p["t"]), y(p[key])))
            elif seg:
                segs.append(seg)
                seg = []
        if seg:
            segs.append(seg)
        for s_ in segs:
            out.append('<polyline points="%s" class="%s"/>' % (" ".join(s_), cls))
    for t, label, cls in marks:
        if t0 <= t <= t1:
            out.append('<line x1="%.1f" x2="%.1f" y1="8" y2="%d" class="m%s"/><text x="%.1f" y="%d" class="ml">%s</text>'
                       % (x(t), x(t), H - B, cls, x(t) + 2, 18 if cls == "set" else 30, html.escape(label)))
    out.append('<text x="%d" y="%d" class="ax">0 s</text><text x="%d" y="%d" class="ax" text-anchor="end">%.0f s</text>'
               % (L, H - 6, W - 10, H - 6, t1 - t0))
    out.append("</svg>")
    return "".join(out)


def _rows_of(s, sid):
    atts = s["steps"].get(sid, {}).get("attempts", [])
    for att in reversed(atts):
        if att.get("rows"):
            return {r["id"]: r for r in att["rows"]}
    return {}


def coverage_table(s):
    """One row per catalogued object: its read result (S-2 G-n) and its write / function result (S-3 W-n or C-n)."""
    reads, writes = _rows_of(s, "S-2"), _rows_of(s, "S-3")
    snaps = s.get("oid_snaps") or []
    last = next((x for x in reversed(snaps) if x.get("mode") == "catalog"), snaps[-1] if snaps else None)
    lastv = (last or {}).get("values", {})
    ctl_steps = collections.defaultdict(list)
    for st in PLAN:
        if st["kind"] == "control":
            for c in st["cmds"]:
                if st["id"] not in ctl_steps[c["oid"]]:
                    ctl_steps[c["oid"]].append(st["id"])
    out, n_w, read_done, rw_total, rw_done = [], 0, 0, 0, 0
    for i, o in enumerate(cat.O, 1):
        g = reads.get("G-%d" % i)
        rd = g["result"] if g else "todo"
        read_done += 1 if g else 0
        wr = ""
        kind = o["check"].get("rw")
        if o["access"].startswith("RW"):
            rw_total += 1
            parts = []
            if kind == "spinlock":
                w = writes.get("W-SL")
                parts.append("W-SL " + (chip(w["result"]) if w else chip("todo")))
                rw_done += 1 if w else 0
            elif kind:
                n_w += 1
                w = writes.get("W-%d" % n_w)
                parts.append("W-%d %s" % (n_w, chip(w["result"]) if w else chip("todo")))
                rw_done += 1 if w else 0
            ids = ctl_steps.get(o["oid"], [])
            for sid in ids:
                parts.append("%s %s" % (sid, chip(step_status(s["steps"].get(sid, {})))))
            if ids and any(step_status(s["steps"].get(x, {})) != "todo" for x in ids):
                rw_done += 1
            wr = " &nbsp; ".join(parts) or '<span class="small">no write test</span>'
        lv = lastv.get(o["oid"]) if o["oid"] in lastv else (g or {}).get("value")
        out.append("<tr><td class=id>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            html.escape(o["oid"]), html.escape(o["name"]), html.escape(o["access"]),
            html.escape("" if lv is None else str(lv))[:60], chip(rd), wr))
    note = (("Value = last All-OIDs read (%s). " % last["time"] if last else "") + "Read: %d of %d objects tested in S-2. Write: %d of %d read-write objects tested (S-3 for text, config and the "
            "spin lock; the control steps for 8.x, 7.1 and the PPC controls)." % (read_done, len(cat.O), rw_done, rw_total))
    return "".join(out), note


def build_report(app):
    s, d = app.s, app.dir
    poll = load_poll(d)
    meta, conn = s["meta"], s["conn"]
    rows, details = [], []
    counts = collections.Counter()
    for step in PLAN:
        st = s["steps"].get(step["id"], {})
        v = step_status(st)
        counts[v] += 1
        atts = st.get("attempts", [])
        last = atts[-1] if atts else None
        why = (st.get("override") or {}).get("reason") or (st.get("na") or {}).get("reason") or (last or {}).get("why", "")
        if st.get("override"):
            why = "Operator verdict: %s. (Automatic: %s %s)" % (st["override"]["reason"], (last or {}).get("verdict"),
                                                                  (last or {}).get("why", ""))
        rows.append("<tr><td class=id>%s</td><td>%s</td><td>%s</td><td>%s</td><td class=n>%d</td></tr>" % (
            step["id"], html.escape(step["title"]), chip(v), html.escape(why), len(atts)))
        if not atts and not st.get("na"):
            continue
        blk = ['<section class="step"><h3>%s &nbsp; %s %s</h3><p class="why">%s</p>' % (
            step["id"], html.escape(step["title"]), chip(v), html.escape(step.get("why", "")))]
        if step["kind"] == "control":
            blk.append('<p class="small">Expected frame to the UPS: <code>%s</code>. Expected: %s. Previous bench result: %s.</p>'
                       % (html.escape(step["frame"]), html.escape(step["expect"]), html.escape(step["bench"])))
        if st.get("na"):
            blk.append('<p><b>%s</b>: %s (%s)</p>' % ("Not applicable" if st["na"]["kind"] == "na" else "Skipped",
                                                      html.escape(st["na"]["reason"]), st["na"]["time"]))
        for att in atts:
            ev = att.get("evidence", {})
            blk.append('<div class="att"><h4>Attempt %d &nbsp; %s &ndash; %s &nbsp; %s</h4><p>%s</p>' % (
                att["n"], att.get("start_time", ""), att.get("end_time", "") or "", chip(att.get("verdict") or "running"),
                html.escape(att.get("why", ""))))
            if att.get("cmds"):
                blk.append("<table class=mini><tr><th>Time</th><th>Command</th><th>Reply</th><th>ms</th><th>Read-back</th></tr>")
                for c in att["cmds"]:
                    blk.append("<tr><td>%s</td><td>%s<br><code>%s = %s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                        c["time"][11:], html.escape(c["label"]), c["oid"], html.escape(str(c["value"])), c["reply"], c["ms"],
                        html.escape(str(c["readback"] if c["readback"] is not None else "<%s>" % c.get("readback_err")))))
                blk.append("</table>")
            if step["kind"] in ("control", "trap", "power") and att.get("started"):
                t0 = (att.get("t0") or att["started"]) - 10
                t1 = (att.get("ended") or time.time()) + 5
                marks = [(c["t"], "SET " + c["value"], "set") for c in att.get("cmds", [])]
                marks += [(e["t"], e.get("trap", "trap"), "trap") for e in att.get("events", []) if e["kind"] == "trap"]
                marks += [(e["t"], e["kind"].replace("module_", "module ").replace("output_", "output "), "ev")
                          for e in att.get("events", []) if e["kind"] in ("module_lost", "module_back", "module_rebooted",
                                                                          "output_on", "output_off", "output_bypass")]
                blk.append(svg_chart(poll, t0, t1, marks))
                blk.append('<p class="legend"><span class="k lout"></span>output V <span class="k lin"></span>input V '
                           '<span class="k lost"></span>no SNMP answer <span class="k byp"></span>on bypass '
                           '<span class="k mset"></span>SET '
                           '<span class="k mtrap"></span>trap</p>')
            keep = {k: v_ for k, v_ in (ev or {}).items() if k not in ("off_t", "on_t", "back_t", "trap_ids", "counts", "folder") and v_ not in (None, [], "")}
            if keep:
                keep = {k: v_ for k, v_ in ev.items() if k not in ("off_t", "on_t", "back_t", "trap_ids", "counts", "folder")
                        and v_ not in (None, [], "")}
                blk.append('<p class="small"><b>Evidence:</b> %s</p>' % html.escape(
                    "; ".join("%s = %s" % (k, v_) for k, v_ in keep.items())))
            if att.get("answers") or att.get("notes"):
                qs = {q["key"]: q["text"] for q in step.get("questions", [])}
                blk.append('<p class="small"><b>Operator:</b> %s%s</p>' % (
                    html.escape("; ".join("%s %s" % (qs.get(k, k), v_) for k, v_ in att["answers"].items())),
                    (" <b>Notes:</b> " + html.escape(att["notes"])) if att.get("notes") else ""))
            tl = [e for e in att.get("events", []) if e["kind"] not in ("step_start",)]
            if tl:
                blk.append("<details><summary>Timeline (%d events)</summary><table class=mini>" % len(tl))
                t0 = att.get("t0") or att["started"]
                for e in tl:
                    blk.append("<tr><td>%s</td><td>%+.1f s</td><td>%s</td></tr>" % (e["time"][11:], e["t"] - t0, html.escape(e["text"])))
                blk.append("</table></details>")
            if att.get("rows"):
                bad = [r for r in att["rows"] if r["result"] not in ("PASS", "INFO")]
                blk.append("<details><summary>%d checks, %d not PASS</summary><table class=mini><tr><th>ID</th><th>Function</th>"
                           "<th>Result</th><th>Detail</th></tr>" % (len(att["rows"]), len(bad)))
                for r in (bad + [r for r in att["rows"] if r not in bad]):
                    blk.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                        r["id"], html.escape(str(r["name"])), r["result"], html.escape(str(r["detail"]))))
                blk.append("</table></details>")
            blk.append("</div>")
        blk.append("</section>")
        details.append("".join(blk))
    # trap matrix
    trows = []
    for t in cat.TRAPS:
        got = [x for x in s["traps"] if x["id"] == t["id"]]
        steps_ = sorted({x.get("step", "-") for x in got})
        form = sorted({x.get("form", "") for x in got})
        trows.append("<tr><td class=id>%s</td><td>%s</td><td>%s</td><td class=n>%d</td><td>%s</td><td>%s</td></tr>" % (
            t["id"], html.escape(t["name"]), chip("PASS") if got else chip("todo").replace("NOT RUN", "NOT SEEN"),
            len(got), ", ".join(steps_), html.escape(", ".join(form))))
    coverage, cov_n = coverage_table(s)
    unit = unit_cfg(meta)
    byp_txt = {"yes": "Yes - turning the inverter off moves the load to bypass (still powered from the input)",
               "no": "No - turning the inverter off removes the output", "unset": "not set"}.get(unit["bypass"], unit["bypass"])
    va = s.get("vscale_auto") or {}
    vtxt = {"1": "1 V (set by operator)", "0.1": "0.1 V (set by operator)"}.get(str(unit["vscale"])) or (
        "auto: " + (", ".join("%s read in 0.1 V units (from %s)" % ({"outV": "upsOutputVoltage", "inV": "upsInputVoltage"}[k], t)
                              for k, t in va.items()) or "1 V units, as RFC 1628"))
    ol = []
    if va or str(unit["vscale"]) == "0.1":
        ol.append("<li><b>Voltage scale:</b> %s served in 0.1 V units (e.g. 1200 for 120 V). RFC 1628 defines upsInputVoltage "
                  "and upsOutputVoltage in 1 V units, so a manager would show 1200 V. Values in this report are scaled to volts; "
                  "poll.csv keeps the raw readings.</li>" % html.escape(", ".join(
                      {"outV": "upsOutputVoltage", "inV": "upsInputVoltage"}[k] for k in va) or "the voltages are"))
    byp_steps = []
    for st_ in PLAN:
        for att in s["steps"].get(st_["id"], {}).get("attempts", []):
            if st_.get("effect") in ("off", "offon") and (att.get("evidence") or {}).get("bypass_dt") is not None:
                byp_steps.append("%s#%d (+%.1f s)" % (st_["id"], att["n"], att["evidence"]["bypass_dt"]))
    if byp_steps:
        ol.append("<li><b>Transfer to bypass:</b> after the inverter was turned off the load went to bypass in %s. %s</li>" % (
            html.escape(", ".join(byp_steps)),
            "This unit has a bypass: the inverter-off commands are judged as working, but the load stays powered from the "
            "input. RFC 1628 upsShutdownAfterDelay / upsRebootWithDuration expect the output off, so a manager using them to "
            "de-energise the load will not get that on a bypass unit." if unit["bypass"] == "yes" else
            "The unit is set as having no bypass, so these count as output OFF; the module still reports bypass."))
    if app.poll_skip:
        ol.append("<li>Not served by the agent, so not polled: %s.</li>" % html.escape(", ".join(sorted(app.poll_skip))))
    obs = ("<h2>Observations</h2><ul>%s</ul>" % "".join(ol)) if ol else ""
    restores = "".join("<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (r["time"], html.escape(r["label"]), r["reply"])
                       for r in s.get("restores", []))
    summary = " &nbsp; ".join("%s %d" % (chip(k), n) for k, n in sorted(counts.items()))
    css = """body{font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#202124;max-width:980px;margin:24px auto;padding:0 16px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:28px 0 8px;border-bottom:2px solid #1f3a5f;padding-bottom:4px;color:#1f3a5f}
h3{font-size:16px;margin:22px 0 4px}h4{font-size:13px;margin:10px 0 4px;color:#3c4043}table{border-collapse:collapse;width:100%}
td,th{border:1px solid #dadce0;padding:4px 6px;vertical-align:top;text-align:left}th{background:#1f3a5f;color:#fff;font-weight:600}
.chip{display:inline-block;color:#fff;border-radius:10px;padding:0 8px;font-size:12px;font-weight:600;white-space:nowrap}
.id{font-family:Consolas,monospace;white-space:nowrap}.n{text-align:right}.mini td,.mini th{font-size:12px}.small{font-size:12.5px;color:#3c4043}
.why{color:#5f6368;margin:0 0 6px}.att{border-left:3px solid #dadce0;padding-left:10px;margin:8px 0}code{font-size:12px}
.chart{background:#fafafa;border:1px solid #e0e0e0;margin:6px 0}.grid{stroke:#e0e0e0}.ax{font-size:10px;fill:#5f6368}
.lout{fill:none;stroke:#1a73e8;stroke-width:2}.lin{fill:none;stroke:#9aa0a6;stroke-width:1.2;stroke-dasharray:3 2}.lost{fill:#f6c9c5}
.mset{stroke:#1f3a5f;stroke-width:1.5;stroke-dasharray:4 2}.mtrap{stroke:#8e24aa;stroke-width:1.5}.mev{stroke:#b26a00;stroke-width:1}
.ml{font-size:10px;fill:#3c4043}.legend{font-size:11px;color:#5f6368}.k{display:inline-block;width:14px;height:3px;margin:0 4px 3px 10px;vertical-align:middle;background:#1a73e8}
.k.lin{background:#9aa0a6}.k.lost{background:#f6c9c5;height:8px}.byp{fill:#ffe0b2}.k.byp{background:#ffe0b2;height:8px}.k.mset{background:#1f3a5f}.k.mtrap{background:#8e24aa}
.meta td:first-child{width:200px;font-weight:600;background:#f5f5f3}@media print{details{display:block}details>summary{display:none}}"""
    doc = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>ISR301 SNMP bench report %s</title><style>%s</style></head><body>
<h1>ISR301 SNMP function test report</h1><p class="why">iSite PRO agent - every supported trap and control function, one at a time.
Generated %s by bench_app %s%s.</p>
<h2>Unit and set-up</h2><table class="meta">
<tr><td>Unit</td><td>%s &nbsp; serial %s</td></tr><tr><td>Agent / model reported</td><td>%s / %s (%s)</td></tr>
<tr><td>Module address</td><td>%s, community '%s'</td></tr><tr><td>Test machine</td><td>%s (trap receiver UDP %s %s)</td></tr>
<tr><td>Battery fitted</td><td>%s</td></tr><tr><td>Bypass fitted</td><td>%s</td></tr>
<tr><td>Voltage units</td><td>%s</td></tr><tr><td>Operator</td><td>%s</td></tr><tr><td>Session</td><td>%s, started %s</td></tr>
<tr><td>Notes</td><td>%s</td></tr></table>
%s<h2>Summary</h2><p>%s</p>
<table><tr><th>ID</th><th>Function</th><th>Result</th><th>Evidence</th><th>Tries</th></tr>%s</table>
<h2>Traps received</h2><table><tr><th>ID</th><th>Trap</th><th>Seen</th><th>Count</th><th>During step</th><th>Form</th></tr>%s</table>
<p class="small">Form "28062 form (enterprise 1.3.6.1.4.1.8072.4)" = sent under the Net-SNMP enterprise instead of
RFC 1628 upsTraps (1.3.6.1.2.1.33.2): managers loaded with the UPS-MIB will not recognise it (deviation D-1).</p>
%s
<h2>OID coverage (every supported object)</h2><p class="small">%s</p>
<table class="mini"><tr><th>OID</th><th>Object</th><th>Access</th><th>Value</th><th>Read (S-2)</th><th>Write / function</th></tr>%s</table>
<h2>Step details</h2>%s
<h2>Method</h2><p class="small">The test machine polled the module once a second throughout (sysUpTime, output source and voltage,
input voltage, battery status, alarms, the 8.2 / 8.3 / 8.4 read-backs, snmpOutTraps) and pinged it every 2 s. A missed poll is
recorded, not retried; three in a row mark the module as lost. A sysUpTime that restarts marks a module reboot. Each control
command was confirmed by the operator before it was sent once (never repeated automatically). The output state comes from
every state object, not the voltage alone: upsOutputSource, PPC upsBaseOutputStatus and the upsAlarmTable (walked every 3 s)
give ON (inverter) / BYPASS / OFF; upsOutputVoltage below %s V also means off. A high voltage alone does not mean the
inverter is on: while on bypass the DSP reports the input voltage as the output voltage. On a unit with no bypass fitted the
bypass signs count as OFF. Where SNMP could not see it, the operator's answer is used. Raw data: poll.csv, traps.csv,
events.jsonl, session.json in the session folder (poll.csv keeps the raw readings and the scaled volts).</p></body></html>"""
    out = doc % (
        html.escape(d.name), css, now_iso(), VERSION, " - DEMO (simulated UPS, %s)" % s.get("demo") if s.get("demo") else "",
        html.escape(meta.get("model_label", "")), html.escape(meta.get("serial", "") or "-"),
        html.escape(str(conn.get("agent", "-"))), html.escape(str(conn.get("model", "-"))), html.escape(str(conn.get("sysName", ""))),
        html.escape(app.a.host), html.escape(app.a.community), html.escape(app.me), app.a.trap_port,
        "" if app.listener else "(NOT RUNNING)", html.escape(meta.get("battery", "")), html.escape(byp_txt), html.escape(vtxt),
        html.escape(meta.get("operator", "") or "-"),
        html.escape(d.name), html.escape(s.get("created", "")), html.escape(meta.get("notes", "") or "-"),
        obs, summary, "".join(rows), "".join(trows),
        ("<h2>Restore commands sent</h2><table><tr><th>Time</th><th>Command</th><th>Reply</th></tr>%s</table>" % restores)
        if restores else "", cov_n, coverage, "".join(details), "%g" % unit["off_v"])
    (d / "report.html").write_text(out, encoding="utf-8")
    with open(d / "results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["step", "function", "status", "attempt", "start", "end", "verdict", "why", "commands", "answers", "notes"])
        for step in PLAN:
            st = s["steps"].get(step["id"], {})
            for att in st.get("attempts", []) or [{}]:
                w.writerow([step["id"], step["title"], step_status(st), att.get("n", ""), att.get("start_time", ""),
                            att.get("end_time", ""), att.get("verdict", ""), att.get("why", ""),
                            " | ".join("%s -> %s" % (c["label"], c["reply"]) for c in att.get("cmds", [])),
                            json.dumps(att.get("answers", {})), att.get("notes", "")])
    return out


# ====================================================================== web server
class Handler(BaseHTTPRequestHandler):
    app = None

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json", extra=None):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = urlparse(self.path).path
        a = self.app
        try:
            if p in ("/", "/index.html"):
                return self._send(200, (HERE / "bench_ui.html").read_bytes(), "text/html; charset=utf-8")
            if p == "/api/plan":
                return self._send(200, json.dumps({"plan": PLAN, "fw": cat.FW_VERSION}, default=str))
            if p == "/api/state":
                return self._send(200, json.dumps(a.state(), default=str))
            if p == "/api/oids":
                return self._send(200, json.dumps(a.oids(), default=str))
            if p == "/report":
                return self._send(200, build_report(a), "text/html; charset=utf-8")
            if p == "/download":
                build_report(a)
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                    for f in a.dir.rglob("*"):
                        if f.is_file() and not f.name.endswith(".tmp"):
                            z.write(f, f.relative_to(a.dir.parent))
                return self._send(200, buf.getvalue(), "application/zip",
                                  {"Content-Disposition": 'attachment; filename="isr301_snmp_%s.zip"' % a.dir.name})
        except Exception as e:
            traceback.print_exc()
            return self._send(500, json.dumps({"error": str(e)}))
        self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        p = urlparse(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            body = {}
        a = self.app
        try:
            if p == "/api/start":
                r = a.start(body["step"], body)
            elif p == "/api/answer":
                r = a.answer(body["step"], body)
            elif p == "/api/action":
                r = a.control(body)
            else:
                return self._send(404, json.dumps({"error": "not found"}))
        except Exception as e:
            traceback.print_exc()
            r = {"error": str(e)}
        self._send(200, json.dumps(r, default=str))


def main():
    try:
        sys.stdout.reconfigure(line_buffering=True)        # show the URL at once, even when piped / under sudo
    except (AttributeError, ValueError):
        pass
    cfg = {}
    for name in ("monitor_settings.json", "sim_settings.json"):
        p = HERE / name
        if p.exists():
            try:
                cfg = {**json.loads(p.read_text()), **cfg}
            except Exception:
                pass
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default=cfg.get("host"))
    ap.add_argument("--port", type=int, default=161)
    ap.add_argument("--community", default=cfg.get("community", "public"))
    ap.add_argument("--ro-community", default=cfg.get("ro_community") or None)
    ap.add_argument("--bind", default=cfg.get("bind") or None, help="source IP for SNMP requests")
    ap.add_argument("--trap-bind", default="0.0.0.0")
    ap.add_argument("--trap-port", type=int, default=int(cfg.get("trap_port", 162)))
    ap.add_argument("--poll", type=float, default=1.0, help="seconds between status polls (default 1)")
    ap.add_argument("--web-port", type=int, default=8080)
    ap.add_argument("--web-bind", default="0.0.0.0", help="127.0.0.1 = only this machine's browser")
    ap.add_argument("--new", action="store_true", help="start a new session instead of continuing the last open one")
    ap.add_argument("--out", help="sessions folder")
    ap.add_argument("--demo", nargs="?", const="working", choices=["working", "28062"],
                    help="practice against a simulated UPS with no battery: 'working' (default, RFC 1628 behaviour) "
                         "or '28062' (behaves like the faults seen on the bench unit)")
    a = ap.parse_args()
    if not a.host and not a.demo:
        ap.error("--host is required (or run 'sh run.sh setup' first)")
    app = App(a)
    Handler.app = app
    srv = ThreadingHTTPServer((a.web_bind, a.web_port), Handler)
    srv.daemon_threads = True
    urls = ["http://localhost:%d" % a.web_port]
    if app.me and app.me not in ("?", "127.0.0.1"):
        urls.append("http://%s:%d" % (app.me, a.web_port))
    print("\nISR301 SNMP bench test %s  -  module %s:%d community '%s'%s" % (
        VERSION, a.host, a.port, a.community, "  (DEMO)" if a.demo else ""))
    print("Session folder: %s" % app.dir, flush=True)
    if app.trap_err:
        print("WARNING: " + app.trap_err)
    print("\nOpen in a browser:  " + "   or   ".join(urls))
    print("Ctrl+C to stop (the session is saved continuously; start again to continue it).\n", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped - data in %s" % app.dir)


if __name__ == "__main__":
    main()

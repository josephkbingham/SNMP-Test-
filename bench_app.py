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

VERSION = "1.2"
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
LOST_S = 10.0        # no SNMP answer for this long = module lost. Shorter silences are the agent being busy: the 28062
                     # module stops answering for 2-5 s after every SET and about every 15 s (ping still answers).
BOOT_TICKS = 6000    # sysUpTime under 60 s: right after a module start the agent serves source 'other' with no UPS data
SKIP_RETRY_S = 30.0  # an object answered noSuchName is left out of the poll this long, then asked again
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
    up = d.get("up")
    if isinstance(up, int) and up < BOOT_TICKS and src not in (3, 4, 5):
        return None, "module just restarted, UPS data not ready yet"     # serves 'other' for a few s after boot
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
            self._later(14, up)
        elif name == "reboot-module":
            self.trap(cat.NS_ENT, 6, 2, [])
            self.dead = True

            def up():
                self.dead, self.boot = False, time.time()
                self.trap(cat.SYSOID, 0, 0, [])
            self._later(14, up)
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
        self.poll_c = Client(a.host, a.port, a.community, False, max(2.0, 2 * a.poll), 0, a.bind)  # a busy agent answers late
        self.hist = collections.deque(maxlen=7200)
        self.live = {}
        self.mod_state, self.fails, self.lost_at, self.last_up, self.last_up_t, self.out_on = "unknown", 0, None, None, None, None
        self.ping = None
        self.out_st, self.alarm_ids, self.alarm_t, self.poll_skip, self.skip_count = None, [], 0.0, {}, {}
        self.last_ok_t, self.gap_start, self.gaps = time.time(), None, collections.deque(maxlen=500)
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
        now = time.time()
        want = [(k, o) for k, o in POLL if self.poll_skip.get(k, 0) <= now]
        try:
            for _ in range(3):
                es, ei, vbs, ms = self.poll_c.request(0xA0, [(o, None) for _, o in want], retries=0)
                if es == 2 and 1 <= ei <= len(want):            # noSuchName: leave that object out for a while
                    k = want[ei - 1][0]
                    self.poll_skip[k] = time.time() + SKIP_RETRY_S
                    self.skip_count[k] = self.skip_count.get(k, 0) + 1
                    if self.skip_count[k] == 1:
                        self.event("note", "Poll: the agent answered noSuchName for %s (%s) - e.g. UPS data not ready "
                                   "after a module restart. Asked again every %.0f s." % (k, want[ei - 1][1], SKIP_RETRY_S))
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
            if self.gap_start is not None:
                self.gaps.append((self.gap_start, t))
                self.gap_start = None
            self.last_ok_t = t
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
            if self.gap_start is None:
                self.gap_start = t
            if t - self.last_ok_t >= self.a.lost_after and self.mod_state != "lost":
                self.lost_at = self.last_ok_t
                self.mod_state = "lost"
                self.out_on = self.out_st = None
                evs.append(("module_lost", "Module stopped answering SNMP (no answer for %.0f s); ping %s" % (
                    t - self.last_ok_t,
                    {True: "still answers", False: "no answer either (no power / no network)", None: "n/a"}[self.ping])))
            elif self.mod_state == "up":
                self.mod_state = "slow"            # busy agent: not counted as lost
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
               "verdict": None, "why": "", "pre": dict(self.live), "precondition_ok": None, "unit": self.unit(), "app": VERSION}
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

    def _evidence(self, step, att, samples=None):
        t0 = att.get("t0") or att["started"]
        t1 = att.get("ended") or time.time()
        src = list(self.hist) if samples is None else samples
        return evidence(step, att, [h for h in src if t0 - 0.01 <= h["t"] <= t1], t0, t1, self.s["traps"],
                        getattr(self.a, "lost_after", LOST_S))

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
                    "unit": self.unit(), "vscale_auto": self.s.get("vscale_auto", {}),
                    "poll_skip": sorted(k for k, u in self.poll_skip.items() if u > time.time()),
                    "oid_job": {k: self.oid_job.get(k) for k in ("running", "done", "total", "mode", "time")},
                    "lost_after": self.a.lost_after}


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


# ====================================================================== evidence
def evidence(step, att, samples, t0, t1, traps, lost_after=LOST_S):
    """What the polls show for one attempt. Works on live samples or on poll.csv rows (report rebuild).
    A change of state is only seen at the first answered poll after it; when the agent was silent just before, the
    change happened somewhere in between: *_lo_dt is the last poll that still showed the old state."""
    eff = step.get("effect")
    ok_s = [h for h in samples if h["ok"]]
    ev = {"window_s": round(t1 - t0, 1), "samples": len(samples), "answered": len(ok_s)}
    pre_on = att["pre"].get("on")
    pre_st = att["pre"].get("st")
    ev["pre_output"] = {"on": "ON", "off": "OFF", "bypass": "BYPASS"}.get(pre_st) or         {True: "ON", False: "OFF", None: "unknown"}[pre_on]
    # silences: runs of unanswered polls
    gaps, g0 = [], None
    for h in samples:
        if not h["ok"]:
            g0 = h["t"] if g0 is None else g0
        elif g0 is not None:
            gaps.append((g0, h["t"]))
            g0 = None
    if g0 is not None:
        gaps.append((g0, t1))
    long_gaps = [(x, y) for x, y in gaps if y - x >= lost_after]
    ev["gaps"] = len(gaps)
    ev["longest_gap_s"] = round(max([y - x for x, y in gaps] or [0]), 1)
    ev["module_lost"] = bool(long_gaps)
    ev["lost_s"] = round(sum(y - x for x, y in long_gaps))
    ev["module_back"] = bool(long_gaps) and any(h["t"] > long_gaps[-1][0] for h in ok_s)
    ev["module_rebooted"] = any(e["kind"] == "module_rebooted" for e in att.get("events", []))
    # state changes, with the window they fall in
    off_t = on_t = back_t = byp_t = None
    lo = {}
    prev = None
    states = collections.Counter(h.get("st") or "?" for h in ok_s)
    for h in ok_s:
        before = prev["t"] if prev else t0
        if h["on"] is False and off_t is None:
            off_t, lo["off"] = h["t"], before          # inverter no longer supplies the load: off or bypass
        if h.get("st") == "bypass" and byp_t is None:
            byp_t, lo["byp"] = h["t"], before
        if h["on"] is True and on_t is None and (pre_on is False or off_t is not None or eff == "on"):
            on_t, lo["on"] = h["t"], before
        if off_t is not None and h["on"] is True and back_t is None and h["t"] > off_t:
            back_t, lo["back"] = h["t"], before
        prev = h
    if eff in ("off", "offon") and off_t is None and long_gaps:
        ev["off_by_loss"] = True                  # module went away: output state unknown, operator decides
    if eff == "on" and pre_on is True:
        on_t = None
    if byp_t and eff in ("off", "offon"):         # a turn-on step starting on bypass is its precondition
        ev["bypass_dt"] = round(byp_t - t0, 1)
    rel = lambda x: round(max(0.0, x - t0), 1) if x else None      # noqa: E731
    ev.update(off_t=off_t, on_t=on_t, back_t=back_t, off_dt=rel(off_t), on_dt=rel(on_t), back_dt=rel(back_t),
              off_lo_dt=rel(lo.get("off")) if off_t else None, on_lo_dt=rel(lo.get("on")) if on_t else None,
              back_lo_dt=rel(lo.get("back")) if back_t else None,
              stayed_on=bool(ok_s) and all(h["on"] is True for h in ok_s) and not long_gaps)
    batt = [h["t"] for h in ok_s if h.get("src") == 5]
    if batt and step["kind"] == "control":
        ev["battery_from_dt"], ev["battery_to_dt"] = rel(batt[0]), rel(batt[-1])
    ev["states_seen"] = ", ".join("%s %d" % (k, n) for k, n in states.most_common())
    whys = [h.get("state_why") for h in ok_s if h.get("state_why")]
    if whys:
        ev["state_signals"] = "; ".join(sorted(set(whys))[:4])
    vs = [h.get("outV_V") for h in ok_s if h.get("outV_V") is not None]
    if vs:
        ev["outV_range"] = "%s..%s V" % (min(vs), max(vs))
    tr = [x for x in traps if att["started"] - 0.5 <= x["t"] <= t1 + 0.5]
    ev["traps"] = ["%s %s" % (x["id"], x["name"]) for x in tr]
    ev["trap_ids"] = sorted({x["id"] for x in tr})
    okv = [h for h in ok_s if isinstance(h.get("outTraps"), int)]
    pre_tr = att["pre"].get("outTraps")
    if okv and isinstance(pre_tr, int):
        if ev["module_rebooted"] or okv[-1]["outTraps"] < pre_tr:
            ev["outTraps_reset"] = True           # the counter starts again at 0 when the module restarts
        else:
            ev["outTraps_delta"] = okv[-1]["outTraps"] - pre_tr
    ev["test_summary"] = sorted({h.get("test") for h in ok_s if h.get("test") is not None})
    return ev


def when(seen, lo, exp=None, tol=None):
    """('at +34 s' or 'between +16 and +20 s', within_tolerance)."""
    if seen is None:
        return "", None
    if lo is not None and seen - lo > 2.5:
        txt = "between +%.0f and +%.0f s" % (lo, seen)            # the module did not answer in between
        ok = None if exp is None else (lo <= exp + tol and seen >= exp - tol)
    else:
        txt = "at +%.1f s" % seen
        ok = None if exp is None else abs(seen - exp) <= tol
    return txt, ok


# ====================================================================== verdicts
def judge(step, att, s):
    v, why = _judge(step, att, s)
    ev = att.get("evidence") or {}
    if step["kind"] == "control" and ev.get("battery_from_dt") is not None:
        why += (" Unexpected: the UPS ran ON BATTERY from about +%.0f to +%.0f s during this step (upsOutputSource = "
                "battery%s), with no AC removal planned in this step." % (
                    ev["battery_from_dt"], ev["battery_to_dt"],
                    ", traps " + ", ".join(t for t in ("T-4", "T-7") if t in ev.get("trap_ids", [])) if
                    any(t in ev.get("trap_ids", []) for t in ("T-4", "T-7")) else ""))
        if att.get("notes"):
            why += " Operator note: %s." % att["notes"].rstrip(".")
        if v == "PASS":
            v = "CHECK"
    return v, why


def _judge(step, att, s):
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
        if reply == "noError":
            return "FAIL", "Out-of-range value ACCEPTED (%s); a cancel was sent straight after." % rtxt
        return "PARTIAL", ("Out-of-range value refused, but with the wrong error: %s. RFC 1628 expects badValue (or "
                           "wrongValue); a manager cannot tell this from an agent fault. Read-back %s." % (rtxt, c0.get("readback")))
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
        if ev.get("module_lost") else (" The module also rebooted." if ev.get("module_rebooted") else "")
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
        wt, wok = when(saw, ev.get("off_lo_dt"), exp_off, tol)
        if saw is not None:
            when_ = "off %s (expected %s)" % (wt, "at once" if eff == "offon" else "+%d s" % exp_off)
        else:
            when_ = "turned off - seen by the operator, not by SNMP%s" % (
                " (module silent)" if ev.get("module_lost") else "")
        v = "PASS" if good else "PARTIAL"
        why = "%s; %s %s." % (rtxt, "inverter" if has_byp else "output", when_)
        if saw is not None and not wok:
            v, why = "PARTIAL", why + " Timing outside +/-%.0f s." % tol
        bdt = ev.get("bypass_dt")
        if has_byp and bdt is not None:
            why += (" The load moved to BYPASS at +%.0f s and stayed powered from the input, as expected on a bypass "
                    "unit (RFC 1628 would expect the output off).%s") % (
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
                bt, bok = when(bd, ev.get("back_lo_dt"), step["delay"], tol)
                why += " Back on %s." % ("%s (expected +%d s)" % (bt, step["delay"]) if bd is not None else "(operator)")
                if bd is not None and not bok:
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
        ot, ook = when(saw, ev.get("on_lo_dt"), step["delay"], tol)
        why = "%s; output on %s%s." % (rtxt, "%s (expected +%d s)" % (ot, step["delay"]) if saw is not None else "(operator)",
                                       " - from bypass back to the inverter" if ev.get("pre_output") == "BYPASS" else "")
        if saw is not None and not ook:
            v, why = "PARTIAL", why + " Timing outside +/-%.0f s." % tol
        if not good:
            why += " The function works but the SNMP reply reports an error."
        return v, why + lost
    if eff == "stay_on":
        cancel = att["cmds"][1] if len(att["cmds"]) > 1 else None
        if not cancel:
            return "INCONCLUSIVE", "Cancel was not sent."
        off_seen = ev.get("off_dt") is not None
        c2 = step_status(s["steps"].get("C-2", {}))
        if off_seen or op("out_stayed") == "no":
            return "FAIL", "Arm %s, cancel %s, but the output turned OFF%s - the cancel did not work.%s" % (
                c0["reply"], cancel["reply"], (" " + when(ev["off_dt"], ev.get("off_lo_dt"))[0]) if off_seen else
                " (operator)", lost)
        if ev.get("module_lost") and op("out_stayed") != "yes":
            return "INCONCLUSIVE", ("Arm %s, cancel %s; SNMP never showed the output off, but the module was silent for "
                                    "%.0f s and the operator did not confirm it stayed on.%s") % (
                c0["reply"], cancel["reply"], ev["lost_s"], lost)
        if c2 not in ("PASS", "PARTIAL"):
            return "INCONCLUSIVE", ("Arm %s, cancel %s, output stayed on - but C-2 never showed a delayed shutdown "
                                    "working (C-2: %s), so this does not prove the cancel.") % (c0["reply"], cancel["reply"], c2)
        return ("PASS" if cancel["reply"] == "noError" else "PARTIAL"), \
            "Arm %s, cancel %s (read-back %s); output stayed ON for %.0f s, past the 60 s point%s." % (
                c0["reply"], cancel["reply"], cancel.get("readback"), ev["window_s"],
                " (every answered poll showed it on; %d short silences of up to %.0f s)" % (ev["gaps"], ev["longest_gap_s"])
                if ev.get("gaps") else "")
    return "CHECK", "No rule for this step."


def judge_trap(step, att, ev, ans, s):
    got = ev.get("trap_ids", [])
    exp = step.get("expect_traps", [])
    delta = ev.get("outTraps_delta")
    dtxt = (" The module's trap counter restarted with the module, so it cannot show what was sent."
            if ev.get("outTraps_reset") else "" if delta is None else " Module snmpOutTraps %+d." % delta)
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
        return "PASS", "Received %s.%s%s" % (", ".join(ev.get("traps", [])), "" if ev.get("outTraps_reset") else dtxt,
                                             " Also: %s." % ", ".join(extra) if extra else "")
    if delta and delta > 0:
        return "FAIL", ("%s not received, but the module's snmpOutTraps went up by %d: it sent something that never "
                        "arrived here (receiver address / port / firewall).%s") % (", ".join(missing), delta,
                                                                                   " Received: " + ", ".join(ev["traps"]) if ev.get("traps") else "")
    if ev.get("outTraps_reset") or ev.get("module_rebooted"):
        return "FAIL", "%s not received although the module restarted (sysUpTime started again).%s%s" % (
            ", ".join(missing), dtxt, " Received: " + ", ".join(ev["traps"]) + "." if ev.get("traps") else "")
    return "FAIL", "%s not received; the module's trap counter did not rise either (not sent).%s%s" % (
        ", ".join(missing), dtxt, " Received: " + ", ".join(ev["traps"]) if ev.get("traps") else "")


# ====================================================================== report
VCOL = {"PASS": "#1e7d32", "PARTIAL": "#b26a00", "FAIL": "#b3261e", "CHECK": "#6a3fb5", "INCONCLUSIVE": "#5f6368",
        "N/A": "#5f6368", "SKIPPED": "#5f6368", "todo": "#9aa0a6", "running": "#1a73e8"}


def chip(v):
    return '<span class="chip" style="background:%s">%s</span>' % (VCOL.get(v, "#5f6368"), html.escape(v if v != "todo" else "NOT RUN"))


def load_poll(d):
    """poll.csv rows as samples (same fields the poller keeps). Volts are the scaled ones; older files only have raw
    values: over 400 taken as 0.1 V."""
    rows = []
    files = sorted(Path(d).glob("poll_v*.csv")) + [Path(d) / "poll.csv"]

    def num(r, k):
        x = r.get(k + "_V")
        if x not in ("", None):
            return float(x)
        x = r.get(k)
        if x in ("", None):
            return None
        x = int(x)
        return x / 10.0 if x > 400 else float(x)

    def i(x):
        try:
            return int(x)
        except (TypeError, ValueError):
            return None
    for p in files:
        if not p.exists():
            continue
        with open(p, newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                try:
                    st = r.get("state") or None
                    ok = r["snmp_ok"] == "1"
                    up_ = i(r.get("up"))
                    if st in ("off", "bypass") and up_ is not None and up_ < BOOT_TICKS and i(r.get("src")) not in (3, 4, 5):
                        st = None                       # module still starting (app 1.1 called this off)
                    rows.append(dict(t=float(r["epoch"]), ok=ok, outV=num(r, "outV"), inV=num(r, "inV"),
                                     outV_V=num(r, "outV"), inV_V=num(r, "inV"), st=st if ok else None,
                                     on=(st == "on") if (ok and st) else None, test=i(r.get("test")),
                                     outTraps=i(r.get("outTraps")), up=i(r.get("up")), state_why=r.get("state_why") or "",
                                     src=i(r.get("src")) if ok else None,
                                     ms=float(r["ms"]) if r.get("ms") else None))
                except (ValueError, KeyError, TypeError):
                    pass
    rows.sort(key=lambda r: r["t"])
    return rows


ST_COL = {"on": ("#43a047", "Inverter ON"), "batt": ("#1e88e5", "ON BATTERY"), "bypass": ("#fb8c00", "BYPASS"),
          "off": ("#616161", "OFF"), None: ("#bdbdbd", "unknown")}


def _nice_step(span):
    for st in (2, 5, 10, 15, 20, 30, 60, 120, 300, 600):
        if span / st <= 10:
            return st
    return 1200


def svg_chart(poll, t0, t1, marks, tref=None, expect=(), show_gaps=False):
    """Timeline of one attempt. Top: output / input voltage (if the agent served it). Bottom: a band with the output
    state from the state objects (inverter ON / BYPASS / OFF); hatched = no SNMP answer. X axis in seconds from the
    command (tref). marks: (t, label, kind) kind set|trap|ev. expect: (t, label) dashed green lines.
    show_gaps: shade silences over the whole height (power / reboot steps, where the module going away matters)."""
    tref = tref or t0
    pts = [p for p in poll if t0 <= p["t"] <= t1]
    if t1 <= t0:
        t1 = t0 + 1
    vs = [v for p in pts if p["ok"] for v in (p.get("outV"), p.get("inV")) if v is not None]
    W, L, R_ = 900, 46, 12
    TOP = 44                                   # label rows
    VH = 130 if vs else 0                      # voltage panel
    LANE = 26
    y_lane = TOP + VH + (10 if VH else 0)
    H = y_lane + LANE + 30
    x = lambda t: L + (t - t0) / (t1 - t0) * (W - L - R_)      # noqa: E731
    out = ['<svg viewBox="0 0 %d %d" width="100%%" class="chart" role="img">' % (W, H),
           '<defs><pattern id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
           '<rect width="6" height="6" fill="#fff"/><line x1="0" y1="0" x2="0" y2="6" stroke="#bdbdbd" stroke-width="2"/>'
           '</pattern></defs>']
    # x grid + axis
    step = _nice_step(t1 - t0)
    k0 = int((t0 - tref) // step) * step
    k = k0
    while tref + k <= t1:
        tx = tref + k
        if tx >= t0:
            out.append('<line x1="%.1f" x2="%.1f" y1="%d" y2="%d" class="grid"/>' % (x(tx), x(tx), TOP, y_lane + LANE))
            out.append('<text x="%.1f" y="%d" class="ax" text-anchor="middle">%s</text>' % (
                x(tx), y_lane + LANE + 14, ("%+d s" % k) if k else "0"))
        k += step
    out.append('<text x="%d" y="%d" class="ax">0 = command sent%s</text>' % (
        L, y_lane + LANE + 27, (" (%s)" % now_iso(tref)[11:]) if tref else ""))
    # gaps (silences)
    segs, cur = [], None
    for i_, p in enumerate(pts):
        nxt = pts[i_ + 1]["t"] if i_ + 1 < len(pts) else min(t1, p["t"] + 1)
        stt = ("batt" if p.get("st") == "on" and p.get("src") == 5 else p.get("st")) if p["ok"] else "gap"
        if cur and cur[0] == stt and p["t"] - cur[2] < 5:
            cur[2] = nxt
        else:
            if cur:
                segs.append(cur)
            cur = [stt, p["t"], nxt]
    if cur:
        segs.append(cur)
    if show_gaps and VH:
        for stt, a, b in segs:
            if stt == "gap" and b - a >= 3:
                out.append('<rect x="%.1f" y="%d" width="%.1f" height="%d" class="lost"/>' % (x(a), TOP, max(1.5, x(b) - x(a)), VH))
    # voltage panel
    if VH:
        ymax = max(150, int((max(vs) * 1.15) // 50 + 1) * 50)
        y = lambda v: TOP + (1 - v / ymax) * VH                 # noqa: E731
        for v in (0, ymax // 2, ymax):
            out.append('<line x1="%d" x2="%d" y1="%.1f" y2="%.1f" class="grid"/><text x="%d" y="%.1f" class="ax" '
                       'text-anchor="end">%d V</text>' % (L, W - R_, y(v), y(v), L - 4, y(v) + 3, v))
        for key, cls in (("inV", "lin"), ("outV", "lout")):
            seg, lines = [], []
            for p in pts:
                if p["ok"] and p.get(key) is not None:
                    seg.append("%.1f,%.1f" % (x(p["t"]), y(p[key])))
                elif seg and not p["ok"]:
                    continue                                    # bridge short silences
                elif seg:
                    lines.append(seg)
                    seg = []
            if seg:
                lines.append(seg)
            for s_ in lines:
                out.append('<polyline points="%s" class="%s"/>' % (" ".join(s_), cls))
    # state band
    out.append('<text x="%d" y="%d" class="ax" text-anchor="end">output</text>' % (L - 4, y_lane + 17))
    for stt, a, b in segs:
        if stt == "gap":
            fill = "url(#hatch)"
        else:
            fill = ST_COL.get(stt, ST_COL[None])[0]
        w = max(1.0, x(b) - x(a))
        out.append('<rect x="%.1f" y="%d" width="%.1f" height="%d" fill="%s"/>' % (x(a), y_lane, w, LANE, fill))
        if stt != "gap" and w > 70:
            out.append('<text x="%.1f" y="%d" class="lane" text-anchor="middle">%s</text>' % (
                x(a) + w / 2, y_lane + 17, ST_COL.get(stt, ST_COL[None])[1]))
    out.append('<rect x="%d" y="%d" width="%d" height="%d" fill="none" stroke="#9e9e9e"/>' % (L, y_lane, W - L - R_, LANE))
    # markers with labels in 3 rows so they do not overlap
    rows_end = [-1e9, -1e9, -1e9]
    items = sorted([(t, lab, kind) for t, lab, kind in marks if t0 <= t <= t1] +
                   [(t, lab, "exp") for t, lab in expect if t0 <= t <= t1])
    for t, lab, kind in items:
        xx = x(t)
        cls = {"set": "mset", "trap": "mtrap", "exp": "mexp"}.get(kind, "mev")
        out.append('<line x1="%.1f" x2="%.1f" y1="%d" y2="%d" class="%s"/>' % (xx, xx, TOP - 4, y_lane + LANE, cls))
        lab = lab if len(lab) <= 34 else lab[:33] + "…"
        wlab = 5.6 * len(lab) + 6
        r = next((i_ for i_ in range(3) if rows_end[i_] < xx), None)
        if r is None:
            r = rows_end.index(min(rows_end))
        rows_end[r] = xx + wlab
        anchor = "start" if xx + wlab < W else "end"
        out.append('<text x="%.1f" y="%d" class="ml %s" text-anchor="%s">%s</text>' % (
            xx + (3 if anchor == "start" else -3), 12 + 13 * r, cls, anchor, html.escape(lab)))
    out.append("</svg>")
    return "".join(out)


def chart_legend(has_v, gaps, show_gaps, batt=False):
    k = []
    if has_v:
        k += ['<span class="k lout"></span>output V', '<span class="k lin"></span>input V']
    k += ['<span class="k" style="background:%s;height:9px"></span>%s' % (c, t) for c, t in
          [ST_COL["on"]] + ([ST_COL["batt"]] if batt else []) + [ST_COL["bypass"], ST_COL["off"]]]
    if gaps:
        k.append('<span class="k hatch"></span>no SNMP answer%s' % ("" if show_gaps else " (agent busy, a few s)"))
    k += ['<span class="k mset"></span>command', '<span class="k mexp"></span>expected', '<span class="k mtrap"></span>trap']
    if not has_v:
        k.append('<span class="small">(no voltage readings in this step)</span>')
    return '<p class="legend">%s</p>' % " ".join(k)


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


PLAIN = {
    "S-1": "Connect to the SNMP module", "S-2": "Read every supported object", "S-3": "Write the writable objects",
    "T-3": "Trap when SNMP settings are saved", "T-1": "Trap when the SNMP module restarts (coldStart)",
    "C-1": "Set the shutdown type to 'output'", "C-8": "Turn auto-restart off", "C-7": "Turn auto-restart on",
    "C-9": "Start a battery test", "C-10": "Abort a battery test", "C-4": "Refuse an out-of-range shutdown delay",
    "C-2": "Shut the output down after 30 s", "C-5": "Start the output up after 10 s", "C-3": "Cancel a pending shutdown",
    "C-6": "Reboot: output off, back on after 10 s", "C-11": "Vendor MIB: output off", "C-13": "Vendor MIB: output on",
    "C-12": "Vendor MIB: reboot (off, back on after 5 s)", "P-1": "AC power lost and restored",
    "T-4": "Traps on battery and back on AC"}
GROUPS = [("PASS", "Works", "ok"), ("PARTIAL", "Works, with remarks", "part"), ("FAIL", "Does not work", "bad"),
          ("CHECK", "Needs a second look", "chk"),
          ("INCONCLUSIVE", "Not proven by this run", "na"), ("N/A", "Not applicable", "na"), ("SKIPPED", "Skipped", "na"),
          ("todo", "Not run", "na"), ("running", "Still running", "na")]
VERDICT_HELP = [("PASS", "The function did what RFC 1628 / the spec says."),
                ("PARTIAL", "It works, but something is off: timing, the wrong reply code, or a value not kept."),
                ("FAIL", "It did not work."),
                ("CHECK", "Something does not add up (operator and SNMP disagree, or an unexpected event): look at the details."),
                ("INCONCLUSIVE", "This run could not show it, e.g. the start condition was not met or an earlier step failed."),
                ("N/A", "Does not apply to this unit (e.g. needs a battery).")]


def short_why(why):
    """First useful sentence of a verdict reason, for the at-a-glance lists."""
    import re
    w = re.sub(r"^SNMP reply noError \(\d+ ms\)[;,]\s*", "", why or "")
    w = re.sub(r"^SNMP reply (\w+) \(\d+ ms\)", r"SNMP reply \1", w)
    m = re.search(r"(?<!\d)\.(\s|$)", w)
    w = w[:m.start()] if m else w
    u = re.search(r"Unexpected: [^.]*", why or "")
    if u:
        w += ". " + u.group(0)
    return (w[:1].upper() + w[1:])[:300]


def rejudge(app, poll):
    """Re-check every finished attempt against poll.csv with the rules of this app version (e.g. short agent
    silences no longer count as the module being lost). The verdict first given is kept as verdict_orig."""
    s = app.s
    if not any(p.get("st") for p in poll):
        return []                                  # poll.csv from app 1.0 has no state column: leave as it was
    changed = []
    for step in PLAN:
        if step["kind"] not in ("control", "trap", "power"):
            continue
        for att in s["steps"].get(step["id"], {}).get("attempts", []):
            if att.get("phase") != "done" or not att.get("ended") or (att.get("why_orig") or att.get("why", "")).startswith("Left without"):
                continue
            if step["kind"] == "control" and not att.get("cmds"):
                continue
            t0 = att.get("t0") or att["started"]
            sm = [h for h in poll if t0 - 0.01 <= h["t"] <= att["ended"]]
            if not sm:
                continue
            att["evidence"] = evidence(step, att, sm, t0, att["ended"], s["traps"], getattr(app.a, "lost_after", LOST_S))
            v, why = judge(step, att, s)
            if (v, why) != (att.get("verdict"), att.get("why")):
                if "verdict_orig" not in att:
                    att["verdict_orig"], att["why_orig"] = att.get("verdict"), att.get("why")
                att["verdict"], att["why"], att["rechecked"] = v, why, VERSION
            if att.get("verdict_orig") and att["verdict_orig"] != att["verdict"]:
                changed.append((step["id"], att["n"], att["verdict_orig"], att["verdict"]))
    try:
        app.save()
    except Exception:
        pass
    return changed


def agent_busy_note(poll):
    gaps, g0 = [], None
    for p in poll:
        if not p["ok"]:
            g0 = p["t"] if g0 is None else g0
        elif g0 is not None:
            gaps.append((g0, p["t"] - g0))
            g0 = None
    short = [g for g in gaps if g[1] < LOST_S]
    if len(short) < 5:
        return ""
    sp = sorted(b[0] - a[0] for a, b in zip(short, short[1:]))
    med = sp[len(sp) // 2] if sp else 0
    lens = sorted(g[1] for g in short)
    ms = sorted(p["ms"] for p in poll if p["ok"] and p.get("ms"))
    return ("<li><b>The SNMP agent pauses:</b> it did not answer %d times, for up to %.0f s (typically %.0f s), about every "
            "%.0f s, and for a few seconds after each SET. Ping kept answering, so the module was busy, not off. These "
            "pauses are not counted as the module being lost (that needs %.0f s of silence). A state change that falls in "
            "a pause is reported as a window (\"between +a and +b s\"). Normal replies took %.0f ms (median).</li>" % (
                len(short), lens[-1], lens[len(lens) // 2], med, LOST_S, ms[len(ms) // 2] if ms else 0))


def build_report(app):
    s, d = app.s, app.dir
    poll = load_poll(d)
    changed = rejudge(app, poll)
    meta, conn = s["meta"], s["conn"]
    unit = unit_cfg(meta)
    byp = unit["bypass"] == "yes"
    E = html.escape
    status = {st["id"]: step_status(s["steps"].get(st["id"], {})) for st in PLAN}
    counts = collections.Counter(status.values())

    def last_att(sid):
        a_ = s["steps"].get(sid, {}).get("attempts", [])
        return a_[-1] if a_ else None

    def reason(sid):
        st = s["steps"].get(sid, {})
        if st.get("override"):
            return "Operator verdict: " + st["override"]["reason"]
        if st.get("na") and status[sid] in ("N/A", "SKIPPED"):
            return st["na"]["reason"]
        return (last_att(sid) or {}).get("why", "")

    # ---- at a glance
    glance = []
    for key, head, cls in GROUPS:
        ids = [st["id"] for st in PLAN if status[st["id"]] == key]
        if not ids:
            continue
        glance.append('<div class="grp %s"><h3>%s <span class="cnt">%d</span></h3><ul>%s</ul></div>' % (
            cls, E(head), len(ids), "".join('<li><a href="#%s"><b>%s</b> %s</a> - %s</li>' % (
                i, i, E(PLAIN.get(i, STEP[i]["title"])), E(short_why(reason(i)))) for i in ids)))
    n_done = sum(counts[k] for k in ("PASS", "PARTIAL", "FAIL", "CHECK", "INCONCLUSIVE"))
    lead = ("%d functions were run on this unit: <b>%d work</b>, <b>%d work with remarks</b>, <b>%d do not work</b>%s%s." % (
        n_done, counts["PASS"], counts["PARTIAL"], counts["FAIL"],
        (", %d need a second look" % counts["CHECK"]) if counts["CHECK"] else "",
        (", %d could not be proven" % counts["INCONCLUSIVE"]) if counts["INCONCLUSIVE"] else ""))
    # ---- observations
    ol = []
    busy = agent_busy_note(poll)
    if busy:
        ol.append(busy)
    va = s.get("vscale_auto") or {}
    if va or str(unit["vscale"]) == "0.1":
        ol.append("<li><b>Voltage units:</b> %s served in 0.1 V units (e.g. 1200 for 120 V). RFC 1628 defines them in 1 V, "
                  "so a standard manager would show 1200 V. Values here are scaled to volts.</li>" % E(", ".join(
                      {"outV": "upsOutputVoltage", "inV": "upsInputVoltage"}[k] for k in va) or "the voltages are"))
    byp_steps = ["%s (%s)" % (st_["id"], when(att["evidence"]["bypass_dt"], None)[0])
                 for st_ in PLAN if st_.get("effect") in ("off", "offon")
                 for att in s["steps"].get(st_["id"], {}).get("attempts", [])[-1:]
                 if (att.get("evidence") or {}).get("bypass_dt") is not None]
    if byp_steps:
        ol.append("<li><b>Turning the inverter off puts the load on bypass.</b> Seen in %s. %s</li>" % (
            E(", ".join(byp_steps)),
            "This unit has a bypass, and the firmware moves the load to it whenever the inverter stops: the load stays "
            "powered from the AC input. The off commands are judged on the inverter turning off. A manager that uses "
            "upsShutdownAfterDelay or upsRebootWithDuration to remove power from the load will not get that on a bypass unit."
            if byp else "The unit is set as having no bypass, so these count as output OFF, but the module reports bypass."))
    if getattr(app, "skip_count", None):
        ol.append("<li>The agent sometimes answered noSuchName for %s (e.g. just after the module restarted).</li>" % E(
            ", ".join(sorted(app.skip_count))))
    if any(p["ok"] for p in poll) and not any(p["ok"] and p.get("outV") is not None for p in poll[len(poll) // 2:]):
        ol.append("<li>Output and input voltage were not polled in the second half of this session (app 1.1 stopped "
                  "asking after one noSuchName answer). The output state comes from upsOutputSource, upsBaseOutputStatus "
                  "and the alarm table, which were read throughout.</li>")
    if changed:
        ol.append("<li><b>Re-checked with bench app %s rules:</b> %s. The first verdict is shown in each step.</li>" % (
            VERSION, E(", ".join("%s %s &rarr; %s" % (i, o, n) for i, _, o, n in changed)).replace("&amp;rarr;", "&rarr;")))
    obs = '<h2>Findings</h2><ul class="obs">%s</ul>' % "".join(ol) if ol else ""
    # ---- step details
    details = []
    for step in PLAN:
        sid = step["id"]
        st = s["steps"].get(sid, {})
        v = status[sid]
        atts = st.get("attempts", [])
        blk = ['<section class="step" id="%s"><h3>%s %s &nbsp;%s</h3><p class="tech">%s</p>' % (
            sid, sid, E(PLAIN.get(sid, step["title"])), chip(v), E(step["title"]))]
        rows_ = [("What it checks", E(step.get("why", "")))]
        if step["kind"] == "control":
            rows_.append(("Command", "<br>".join("%s<code>%s = %s</code> <span class=small>%s</span>" % (
                ("at +%d s: " % c["at"]) if c["at"] else "", E(c["oid"]), E(_vtxt(c["value"])), E(c["label"])) for c in step["cmds"])))
            exp = step["expect"]
            if byp and step["effect"] in ("off", "offon"):
                exp += " On this bypass unit: the inverter stops and the load moves to bypass (stays powered)."
            rows_.append(("What should happen", E(exp)))
        elif step.get("expect_traps"):
            rows_.append(("What should happen", "Trap%s %s arrive%s." % (
                "s" if len(step["expect_traps"]) > 1 else "", E(", ".join("%s %s" % (t, TRAP_NAME.get(t, "")) for t in step["expect_traps"])),
                "" if len(step["expect_traps"]) > 1 else "s")))
        blk.append('<table class="kv">%s</table>' % "".join("<tr><td>%s</td><td>%s</td></tr>" % r_ for r_ in rows_))
        if st.get("override"):
            blk.append('<p class="note">Operator set the verdict to <b>%s</b>: %s</p>' % (E(st["override"]["verdict"]), E(st["override"]["reason"])))
        if st.get("na"):
            blk.append('<p class="note">%s: %s</p>' % ("Not applicable" if st["na"]["kind"] == "na" else "Skipped", E(st["na"]["reason"])))
        if not atts and not st.get("na"):
            blk.append('<p class="small">Not run.</p>')
        for att in atts:
            ev = att.get("evidence") or {}
            head = "Attempt %d, %s" % (att["n"], (att.get("start_time") or "")[11:]) if len(atts) > 1 else "Result"
            blk.append('<div class="att"><h4>%s %s</h4><p class="what"><b>What happened:</b> %s</p>' % (
                head, chip(att.get("verdict") or "running"), E(att.get("why", ""))))
            if att.get("verdict_orig") and att.get("verdict_orig") != att.get("verdict"):
                blk.append('<p class="small">First verdict (app %s rules): %s %s</p>' % (
                    E(str(att.get("app", "1.1"))), chip(att["verdict_orig"]), E(att.get("why_orig", ""))))
            if att.get("answers") or att.get("notes"):
                qs = {}
                for q in step.get("questions", []):
                    qs[q["key"]] = q.get("text_bypass") if byp and q.get("text_bypass") else q["text"]
                blk.append('<p class="small"><b>Operator saw:</b> %s%s</p>' % (
                    "; ".join("%s <b>%s</b>" % (E(qs.get(k, k)), E(str(v_))) for k, v_ in att["answers"].items()),
                    (" &nbsp;<b>Notes:</b> " + E(att["notes"])) if att.get("notes") else ""))
            if step["kind"] in ("control", "trap", "power") and att.get("started"):
                tref = att.get("t0") or att["started"]
                t0c = tref - 10
                t1c = (att.get("ended") or time.time()) + 5
                marks = [(c["t"], c.get("label", "SET"), "set") for c in att.get("cmds", [])]
                marks += [(x_["t"], x_["id"], "trap") for x_ in s["traps"] if t0c <= x_["t"] <= t1c]
                marks += [(e["t"], "module restarted", "ev") for e in att.get("events", []) if e["kind"] == "module_rebooted"]
                expect = []
                if step["kind"] == "control" and step["effect"] in ("off", "offon", "on"):
                    if step["effect"] == "off":
                        expect = [(tref + step["delay"], "expected off")]
                    elif step["effect"] == "on":
                        expect = [(tref + step["delay"], "expected on")]
                    else:
                        expect = [(tref + step["delay"], "expected back on")]
                show_gaps = step["kind"] in ("power",) or sid == "T-1"
                pts = [p_ for p_ in poll if t0c <= p_["t"] <= t1c]
                if pts:
                    blk.append(svg_chart(poll, t0c, t1c, marks, tref, expect, show_gaps))
                    blk.append(chart_legend(any(p_["ok"] and p_.get("outV") is not None for p_ in pts),
                                            any(not p_["ok"] for p_ in pts), show_gaps,
                                            any(p_["ok"] and p_.get("src") == 5 for p_ in pts)))
            tech = []
            if att.get("cmds"):
                tech.append("<table class=mini><tr><th>Time</th><th>Command</th><th>Reply</th><th>ms</th><th>Read-back</th></tr>")
                for c in att["cmds"]:
                    tech.append("<tr><td>%s</td><td>%s<br><code>%s = %s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                        c["time"][11:], E(c["label"]), c["oid"], E(str(c["value"])), c["reply"], c["ms"],
                        E(str(c["readback"] if c.get("readback") is not None else "<%s>" % c.get("readback_err")))))
                tech.append("</table>")
            keep = {k: v_ for k, v_ in ev.items() if k not in ("off_t", "on_t", "back_t", "trap_ids", "counts", "folder")
                    and v_ not in (None, [], "", False)}
            if keep:
                tech.append('<p class="small"><b>Evidence:</b> %s</p>' % E("; ".join("%s = %s" % kv for kv in keep.items())))
            noisy = {"step_start", "output_state"} | ({"module_lost", "module_back"} if not ev.get("module_lost") else set())
            tl = [e for e in att.get("events", []) if e["kind"] not in noisy]
            if tl:
                t0 = att.get("t0") or att["started"]
                tech.append("<table class=mini>%s</table>" % "".join(
                    "<tr><td>%s</td><td>%+.1f s</td><td>%s</td></tr>" % (e["time"][11:], e["t"] - t0, E(e["text"])) for e in tl))
            if att.get("rows"):
                bad = [r for r in att["rows"] if r["result"] not in ("PASS", "INFO")]
                tech.append("<table class=mini><tr><th>ID</th><th>Function</th><th>Result</th><th>Detail</th></tr>%s</table>" % "".join(
                    "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (r["id"], E(str(r["name"])), chip(r["result"]), E(str(r["detail"])))
                    for r in bad + [r for r in att["rows"] if r not in bad]))
            if tech:
                blk.append("<details><summary>Technical details</summary>%s</details>" % "".join(tech))
            blk.append("</div>")
        blk.append("</section>")
        details.append("".join(blk))
    # ---- tables
    srows = "".join("<tr><td class=id><a href='#%s'>%s</a></td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
        st["id"], st["id"], E(PLAIN.get(st["id"], st["title"])), chip(status[st["id"]]), E(short_why(reason(st["id"]))))
        for st in PLAN)
    trows = []
    for t in cat.TRAPS:
        got = [x_ for x_ in s["traps"] if x_["id"] == t["id"]]
        trows.append("<tr><td class=id>%s</td><td>%s</td><td>%s</td><td class=n>%d</td><td>%s</td></tr>" % (
            t["id"], E(t["name"]), chip("PASS").replace("PASS", "RECEIVED") if got else chip("todo").replace("NOT RUN", "NOT SEEN"),
            len(got), ", ".join(sorted({x_.get("step") or "-" for x_ in got}))))
    forms = sorted({x_.get("form", "") for x_ in s["traps"]})
    coverage, cov_n = coverage_table(s)
    restores = "".join("<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (r["time"], E(r["label"]), r["reply"]) for r in s.get("restores", []))
    byp_txt = {"yes": "Yes: when the inverter stops, the load moves to bypass (stays powered from the input)",
               "no": "No: when the inverter stops, the output is off", "unset": "not set"}.get(unit["bypass"], unit["bypass"])
    vtxt = {"1": "1 V (set by operator)", "0.1": "0.1 V (set by operator)"}.get(str(unit["vscale"])) or (
        "0.1 V (detected)" if va else "1 V, as RFC 1628")
    help_ = "".join("<tr><td>%s</td><td>%s</td></tr>" % (chip(k), E(t)) for k, t in VERDICT_HELP)
    css = """body{font:14.5px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#202124;max-width:1000px;margin:24px auto;padding:0 18px}
h1{font-size:26px;margin:0 0 2px}h2{font-size:19px;margin:34px 0 10px;border-bottom:2px solid #1f3a5f;padding-bottom:4px;color:#1f3a5f}
h3{font-size:16px;margin:0 0 6px}h4{font-size:14px;margin:6px 0 4px;color:#3c4043}a{color:inherit;text-decoration:none}a:hover{text-decoration:underline}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #dadce0;padding:5px 7px;vertical-align:top;text-align:left}th{background:#1f3a5f;color:#fff;font-weight:600}
.chip{display:inline-block;color:#fff;border-radius:10px;padding:0 9px;font-size:12px;font-weight:650;white-space:nowrap;line-height:20px}
.id{font-family:Consolas,monospace;white-space:nowrap}.n{text-align:right}.mini td,.mini th{font-size:12px}.small{font-size:12.5px;color:#3c4043}
.sub{color:#5f6368;margin:0 0 14px}.lead{font-size:16px;margin:8px 0 14px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}@media(max-width:800px){.grid2{grid-template-columns:1fr}}
.grp{border-radius:10px;padding:10px 14px;border:1px solid #dadce0}.grp ul{margin:4px 0 0;padding-left:18px}.grp li{margin:3px 0;font-size:13.5px}
.grp .cnt{font-weight:400;color:#5f6368}.grp.ok{background:#e6f4ea;border-color:#b7dfc1}.grp.part{background:#fef3e0;border-color:#f6d39a}
.grp.bad{background:#fde7e5;border-color:#f3b8b3}.grp.chk{background:#efe7fb;border-color:#cdb9f1}.grp.na{background:#f5f5f5}
ul.obs li{margin:6px 0}.step{border:1px solid #dadce0;border-radius:10px;padding:12px 16px;margin:14px 0;break-inside:avoid-page}
.tech{margin:0 0 8px;color:#5f6368;font-size:12.5px;font-family:Consolas,monospace}
table.kv td{border:none;border-bottom:1px solid #f1f3f4;padding:3px 6px}table.kv td:first-child{width:150px;color:#5f6368;white-space:nowrap}
.att{margin:10px 0 2px}.what{margin:4px 0}.note{background:#e8f0fe;border-radius:6px;padding:6px 10px}
code{font-size:12px;background:#f1f3f4;padding:0 3px;border-radius:3px}details{margin:6px 0}summary{cursor:pointer;color:#1a73e8;font-size:13px}
.chart{background:#fff;border:1px solid #e0e0e0;border-radius:6px;margin:8px 0 2px}.grid{stroke:#eeeeee}.ax{font-size:11px;fill:#5f6368}
.lout{fill:none;stroke:#1a73e8;stroke-width:2.2}.lin{fill:none;stroke:#9aa0a6;stroke-width:1.4;stroke-dasharray:5 3}.lost{fill:#fde7e5}
.lane{font-size:12px;fill:#fff;font-weight:650}.mset{stroke:#1f3a5f;stroke-width:1.6;fill:#1f3a5f}.mtrap{stroke:#8e24aa;stroke-width:1.4;fill:#8e24aa}
.mexp{stroke:#2e7d32;stroke-width:1.6;stroke-dasharray:5 3;fill:#2e7d32}.mev{stroke:#b26a00;stroke-width:1.2;fill:#b26a00}.ml{font-size:11px;stroke:none}
.legend{font-size:11.5px;color:#5f6368;margin:2px 0 6px}.k{display:inline-block;width:16px;height:3px;margin:0 4px 3px 10px;vertical-align:middle;background:#1a73e8}
.k.lin{background:#9aa0a6}.k.mset{background:#1f3a5f}.k.mtrap{background:#8e24aa}.k.mexp{background:#2e7d32}
.k.hatch{height:9px;background:repeating-linear-gradient(45deg,#bdbdbd 0 2px,#fff 2px 5px)}
.meta td:first-child{width:190px;font-weight:600;background:#f5f5f3}
@media print{details{display:block}details>summary{display:none}body{max-width:none}.step{page-break-inside:avoid}}"""
    doc = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>ISR301 SNMP test report %(sess)s</title><style>%(css)s</style></head><body>
<h1>SNMP function test report</h1>
<p class="sub">%(unit)s &nbsp;·&nbsp; serial %(serial)s &nbsp;·&nbsp; SNMP module agent %(agent)s &nbsp;·&nbsp; tested %(date)s by %(op)s%(demo)s</p>
<h2>Results at a glance</h2><p class="lead">%(lead)s</p><div class="grid2">%(glance)s</div>
%(obs)s
<h2>How to read this report</h2><table class="mini" style="width:auto">%(help)s</table>
<p class="small">Times are seconds after the command was sent. "Between +16 and +19 s" means the module did not answer SNMP in that
interval, so the change happened somewhere inside it.</p>
<p class="small">Each step's chart shows time in seconds from the command. The coloured band is the UPS output as SNMP reported it
(upsOutputSource, upsBaseOutputStatus and the alarm table): green = inverter on, orange = bypass, grey = off. Hatched = the module did
not answer that poll (normally the agent being busy for a few seconds). The dashed green line is when the change should happen.
The blue line is the output voltage and the grey dashed line the input voltage, when the agent served them.</p>
<h2>Summary</h2><table><tr><th>Step</th><th>Function</th><th>Result</th><th>What happened</th></tr>%(srows)s</table>
<h2>Unit and set-up</h2><table class="meta">
<tr><td>Unit</td><td>%(unit)s, serial %(serial)s</td></tr><tr><td>Reported by the module</td><td>model %(model)s, agent %(agent)s, name %(sysname)s</td></tr>
<tr><td>Battery fitted</td><td>%(batt)s</td></tr><tr><td>Bypass fitted</td><td>%(byp)s</td></tr><tr><td>Voltage units</td><td>%(vtxt)s</td></tr>
<tr><td>Module address</td><td>%(host)s, community '%(comm)s'</td></tr><tr><td>Test machine</td><td>%(me)s, trap receiver UDP %(tport)s</td></tr>
<tr><td>Session</td><td>%(sess)s, started %(created)s; report built %(built)s by bench app %(ver)s</td></tr><tr><td>Notes</td><td>%(notes)s</td></tr></table>
<h2>Step by step</h2>%(details)s
<h2>Traps received</h2><table><tr><th>ID</th><th>Trap</th><th>Seen</th><th>Count</th><th>During step</th></tr>%(trows)s</table>
<p class="small">Form: %(forms)s. "28062 form" = sent under the Net-SNMP enterprise 1.3.6.1.4.1.8072.4 instead of RFC 1628 upsTraps
(1.3.6.1.2.1.33.2), so a manager loaded with the UPS-MIB will not recognise them (deviation D-1).</p>
%(restores)s
<h2>OID coverage</h2><p class="small">%(cov_n)s</p><details><summary>Show all %(ncat)d objects</summary>
<table class="mini"><tr><th>OID</th><th>Object</th><th>Access</th><th>Value</th><th>Read (S-2)</th><th>Write / function</th></tr>%(coverage)s</table></details>
<h2>Method</h2><p class="small">The test machine polled the module every second for the whole session (sysUpTime, output source, the vendor
output status, output and input voltage, load, battery status, alarms, the 8.2 / 8.3 / 8.4 read-backs, snmpOutTraps), walked the alarm
table every 3 s and pinged the module every 2 s. Each control command was confirmed by the operator and sent once, never repeated.
The module counts as lost only after %(lost).0f s without an answer; a sysUpTime that starts again marks a module restart. Output
state comes from the state objects, with a voltage below %(offv)s V also meaning off; a high voltage alone does not mean the inverter is
on, because on bypass the UPS reports the input voltage as the output voltage. Raw data: poll.csv, traps.csv, events.jsonl and
session.json in the session folder.</p></body></html>"""
    out = doc % dict(
        sess=E(d.name), css=css, unit=E(meta.get("model_label", "") or "-"), serial=E(meta.get("serial", "") or "-"),
        agent=E(str(conn.get("agent", "-"))), model=E(str(conn.get("model", "-"))), sysname=E(str(conn.get("sysName", "-"))),
        date=E((s.get("created") or "")[:10]), op=E(meta.get("operator", "") or "-"),
        demo=" &nbsp;·&nbsp; <b>DEMO (simulated UPS, %s)</b>" % E(str(s.get("demo"))) if s.get("demo") else "",
        lead=lead, glance="".join(glance), obs=obs, help=help_, srows=srows, batt=E(meta.get("battery", "")), byp=E(byp_txt),
        vtxt=E(vtxt), host=E(app.a.host), comm=E(app.a.community), me=E(app.me), tport=app.a.trap_port,
        created=E(s.get("created", "")), built=now_iso(), ver=VERSION, notes=E(meta.get("notes", "") or "-"),
        details="".join(details), trows="".join(trows), forms=E(", ".join(forms) or "-"),
        restores=("<h2>Restore commands sent</h2><table><tr><th>Time</th><th>Command</th><th>Reply</th></tr>%s</table>" % restores)
        if restores else "", cov_n=cov_n, ncat=len(cat.O), coverage=coverage, lost=getattr(app.a, "lost_after", LOST_S),
        offv="%g" % unit["off_v"])
    (d / "report.html").write_text(out, encoding="utf-8")
    with open(d / "results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["step", "function", "status", "attempt", "start", "end", "verdict", "why", "commands", "answers", "notes",
                    "first_verdict", "first_why"])
        for step in PLAN:
            st = s["steps"].get(step["id"], {})
            for att in st.get("attempts", []) or [{}]:
                w.writerow([step["id"], step["title"], step_status(st), att.get("n", ""), att.get("start_time", ""),
                            att.get("end_time", ""), att.get("verdict", ""), att.get("why", ""),
                            " | ".join("%s -> %s" % (c["label"], c["reply"]) for c in att.get("cmds", [])),
                            json.dumps(att.get("answers", {})), att.get("notes", ""), att.get("verdict_orig", ""),
                            att.get("why_orig", "")])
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
    ap.add_argument("--lost-after", type=float, default=LOST_S,
                    help="seconds without an SNMP answer before the module counts as lost (default %g)" % LOST_S)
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

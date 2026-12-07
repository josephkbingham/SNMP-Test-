#!/usr/bin/env python
"""ISR301 / iSite PRO SNMP function test, one test per supported function (agent 1.10.28062).

Test IDs match ISR301_SNMP_Supported_OIDs_and_Traps_FW28062.docx and isitepro_oid_catalog.py.
Standard library only.  Defaults (host, community, bind) come from monitor_settings.json.

  Groups (always run unless --only says otherwise)
    G   GET every catalogued OID: served?, ASN type, plausible range
    K   walk the UPS trees: OIDs served but not catalogued / catalogued but missing, alarm table decode
    X   cross-checks: PPC-935 values against RFC 1628, agent version, sysObjectID
    A   access checks (safe): wrong community, SET on read-only, wrong type, read-only community
  Opt-in groups
    W   --writes    text objects SET / read back / restore; config objects SET to their current value
    C   --control   control functions (shutdown, start-up, reboot, auto-restart, tests, PPC controls).
                    TURNS THE UPS OUTPUT OFF.  Run on AC with a dummy load.  Each test asks first.
    T   --traps     trap receiver on UDP 162 plus guided steps (pull AC, restore AC, save SNMP, reboot)

  python isr_snmp_function_test.py                         (G K X A, read-only, safe)
  python isr_snmp_function_test.py --writes --traps
  python isr_snmp_function_test.py --control --only C-2,C-3 --psd-watch 600
  python isr_snmp_function_test.py --selftest              (offline: mock 28062 agent + traps)

Results: function_test_logs\\run_<time>\\results.csv, report.md, traps.csv, control_watch.csv
Watch the serial frames at the same time with ups_sim_app.py "Sniff (real UPS)" (listen only) if you
want the C-tests' 'frame on the wire' column filled in: add --ask-frame and answer per test.
"""
from __future__ import annotations

import argparse
import csv
import datetime
import json
import socket
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from isr_snmp_psd import ERR, dec_oid, enc_int, enc_oid, read_tlv, tlv  # noqa: E402
import isitepro_oid_catalog as cat  # noqa: E402

TAGS = {0x02: "INTEGER", 0x04: "OCTET STRING", 0x05: "NULL", 0x06: "OBJECT IDENTIFIER", 0x40: "IpAddress",
        0x41: "Counter32", 0x42: "Gauge32", 0x43: "TimeTicks", 0x46: "Counter64",
        0x80: "noSuchObject", 0x81: "noSuchInstance", 0x82: "endOfMibView"}
TYPE_TAG = {v: k for k, v in TAGS.items()}
R = cat.RFC
SRC = {1: "other", 2: "none", 3: "normal", 4: "bypass", 5: "battery", 6: "booster", 7: "reducer"}
OFF_V = 20
TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"


# ====================================================================== BER / PDU
def enc_uint(tag, v):
    n = max(1, (v.bit_length() + 8) // 8)
    return tlv(tag, v.to_bytes(n, "big"))


def enc_value(v):
    """None -> NULL, int -> INTEGER, str -> OCTET STRING, ('oid', s) / ('tag', t, x) explicit."""
    if v is None:
        return tlv(0x05, b"")
    if isinstance(v, tuple):
        if v[0] == "oid":
            return enc_oid(v[1])
        if v[0] == "tag":
            t, x = v[1], v[2]
            if t == 0x02:
                return enc_int(x)
            if t in (0x41, 0x42, 0x43, 0x46):
                return enc_uint(t, x)
            if t == 0x06:
                return enc_oid(x)
            if t in (0x80, 0x81, 0x82, 0x05):
                return tlv(t, b"")
            return tlv(t, x.encode("latin1") if isinstance(x, str) else x)
    if isinstance(v, int):
        return enc_int(v)
    return tlv(0x04, str(v).encode("latin1"))


def dec_value(tag, body):
    if tag == 0x02:
        return int.from_bytes(body, "big", signed=True)
    if tag in (0x41, 0x42, 0x43, 0x46):
        return int.from_bytes(body, "big")
    if tag == 0x04:
        return body.decode("latin1")
    if tag == 0x06:
        return dec_oid(body) if body else ""
    if tag == 0x40:
        return ".".join(str(x) for x in body)
    if tag in (0x05, 0x80, 0x81, 0x82):
        return None
    return body.hex()


def build_msg(version, community, pdu_tag, rid, es, ei, binds):
    vb = b"".join(tlv(0x30, enc_oid(o) + enc_value(v)) for o, v in binds)
    pdu = tlv(pdu_tag, enc_int(rid) + enc_int(es) + enc_int(ei) + tlv(0x30, vb))
    return tlv(0x30, enc_int(version) + tlv(0x04, community.encode("latin1")) + pdu)


def build_v1_trap(community, enterprise, agent_ip, generic, specific, ticks, binds):
    vb = b"".join(tlv(0x30, enc_oid(o) + enc_value(v)) for o, v in binds)
    pdu = tlv(0xA4, enc_oid(enterprise) + tlv(0x40, bytes(int(x) for x in agent_ip.split("."))) + enc_int(generic)
              + enc_int(specific) + enc_uint(0x43, ticks) + tlv(0x30, vb))
    return tlv(0x30, enc_int(0) + tlv(0x04, community.encode("latin1")) + pdu)


def _varbinds(b):
    out, k = [], 0
    while k < len(b):
        _, vb, k = read_tlv(b, k)
        _, ob, m = read_tlv(vb)
        t, vv, _ = read_tlv(vb, m)
        out.append((dec_oid(ob), t, dec_value(t, vv)))
    return out


def parse_msg(data):
    _, msg, _ = read_tlv(data)
    _, ver, i = read_tlv(msg)
    _, com, i = read_tlv(msg, i)
    tag, pdu, _ = read_tlv(msg, i)
    d = dict(version=int.from_bytes(ver, "big"), community=com.decode("latin1"), tag=tag)
    if tag == 0xA4:                                   # SNMPv1 Trap-PDU
        f, j = [], 0
        while j < len(pdu):
            t, b, j = read_tlv(pdu, j)
            f.append((t, b))
        d.update(kind="v1", enterprise=dec_oid(f[0][1]), agent=".".join(str(x) for x in f[1][1]),
                 generic=int.from_bytes(f[2][1], "big"), specific=int.from_bytes(f[3][1], "big"),
                 ticks=int.from_bytes(f[4][1], "big"), vbs=_varbinds(f[5][1]))
        return d
    _, rid, j = read_tlv(pdu)
    _, es, j = read_tlv(pdu, j)
    _, ei, j = read_tlv(pdu, j)
    _, vbs, _ = read_tlv(pdu, j)
    d.update(kind="v2" if tag == 0xA7 else "pdu", rid=int.from_bytes(rid, "big", signed=True),
             es=int.from_bytes(es, "big"), ei=int.from_bytes(ei, "big"), vbs=_varbinds(vbs))
    return d


def oid_key(o):
    return tuple(int(x) for x in o.split(".") if x != "")


# ====================================================================== client
class Resp:
    __slots__ = ("err", "tag", "val", "ms", "oid")

    def __init__(self, err=None, tag=None, val=None, ms=0.0, oid=""):
        self.err, self.tag, self.val, self.ms, self.oid = err, tag, val, ms, oid

    def __repr__(self):
        return "<%s>" % self.err if self.err else repr(self.val)


class Client:
    def __init__(self, host, port, community, v2c, timeout=2.0, retries=1, bind=None):
        self.addr, self.c, self.v2c = (host, port), community, v2c
        self.timeout, self.retries = timeout, retries
        self.rid = int(time.time() * 1000) & 0x3FFFFFFF
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)
        if bind:
            try:
                self.sock.bind((bind, 0))
            except OSError:          # saved address not on this machine (other PC, the Pi): let the OS choose
                print("NOTE: source IP %s is not on this machine - sending from the default interface." % bind)
        self.lock = threading.Lock()

    def request(self, tag, binds, community=None, retries=None):
        """returns (es, ei, vbs, ms) or raises socket.timeout"""
        with self.lock:
            last = None
            for _ in range((self.retries if retries is None else retries) + 1):
                self.rid = (self.rid + 1) & 0x3FFFFFFF
                pkt = build_msg(1 if self.v2c else 0, community or self.c, tag, self.rid, 0, 0, binds)
                t0 = time.perf_counter()
                self.sock.sendto(pkt, self.addr)
                end = t0 + self.timeout
                while True:
                    left = end - time.perf_counter()
                    if left <= 0:
                        last = socket.timeout()
                        break
                    self.sock.settimeout(left)
                    try:
                        data, _ = self.sock.recvfrom(65535)
                    except socket.timeout:
                        last = socket.timeout()
                        break
                    except ConnectionResetError:        # ICMP port unreachable on Windows
                        last = socket.timeout()
                        break
                    try:
                        d = parse_msg(data)
                    except Exception:
                        continue
                    if d.get("rid") == self.rid:
                        return d["es"], d["ei"], d["vbs"], (time.perf_counter() - t0) * 1000
            raise last

    def _one(self, tag, oid, value=None, community=None, retries=None):
        t0 = time.perf_counter()
        try:
            es, ei, vbs, ms = self.request(tag, [(oid, value)], community, retries)
        except socket.timeout:
            return Resp("timeout", ms=(time.perf_counter() - t0) * 1000, oid=oid)
        if es:
            return Resp(ERR.get(es, str(es)), ms=ms, oid=oid)
        if not vbs:
            return Resp("empty", ms=ms, oid=oid)
        o, t, v = vbs[0]
        if t in (0x80, 0x81, 0x82):
            return Resp(TAGS[t], t, None, ms, o)
        return Resp(None, t, v, ms, o)

    def get(self, oid, community=None, retries=None):
        return self._one(0xA0, oid, None, community, retries)

    def next(self, oid):
        return self._one(0xA1, oid)

    def set(self, oid, value, community=None):
        return self._one(0xA3, oid, value, community, retries=0)   # never repeat a control SET blindly

    def walk(self, root, limit=2000):
        cur, out = root, []
        for _ in range(limit):
            r = self.next(cur)
            if r.err or not (r.oid == root or r.oid.startswith(root + ".")):
                break
            out.append(r)
            cur = r.oid
        return out


# ====================================================================== trap receiver
def classify(t):
    """-> (catalog trap id or '?', form)"""
    if t["kind"] == "v1":
        ent, gen, spec = t["enterprise"], t["generic"], t["specific"]
        ups = any(o.startswith("1.3.6.1.2.1.33.") for o, _, _ in t["vbs"])
        if gen == 0:
            return "T-1", "v1 generic 0"
        if gen != 6:
            return "?", "v1 generic %d" % gen
        if ent == cat.NS_ENT:
            m = {1: "T-4", 2: "T-5" if ups else "T-2", 3: "T-6" if ups else "T-3", 4: "T-7"}
            return m.get(spec, "?"), "28062 form (enterprise %s)" % cat.NS_ENT
        if ent == "1.3.6.1.2.1.33.2":
            return {1: "T-4", 2: "T-5", 3: "T-6", 4: "T-7"}.get(spec, "?"), "RFC 1628 form"
        if ent.startswith("1.3.6.1.4.1.1364.10.4"):
            return ("T-8" if ent.endswith(".1") else "T-9"), "EnvMon"
        return "?", "v1 enterprise %s/%d" % (ent, spec)
    toid = next((v for o, _, v in t["vbs"] if o == TRAP_OID), "")
    ups = any(o.startswith("1.3.6.1.2.1.33.") for o, _, _ in t["vbs"])
    if toid == "1.3.6.1.6.3.1.1.5.1":
        return "T-1", "v2"
    for base, form in (("1.3.6.1.2.1.33.2.", "v2 RFC 1628"), (cat.NS_ENT + ".0.", "v2 28062 form")):
        if toid.startswith(base):
            n = int(toid.rsplit(".", 1)[1])
            return {1: "T-4", 2: "T-5" if ups or form.endswith("1628") else "T-2",
                    3: "T-6" if ups or form.endswith("1628") else "T-3", 4: "T-7"}.get(n, "?"), form
    return "?", "v2 %s" % toid


class TrapListener(threading.Thread):
    def __init__(self, bind_ip, port, csv_path, echo=True):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.sock.bind((bind_ip or "0.0.0.0", port))
        except OSError:
            if not bind_ip or bind_ip == "0.0.0.0":
                raise
            self.sock.close()                      # address not on this machine: listen on all interfaces
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.bind(("0.0.0.0", port))
        self.sock.settimeout(0.5)
        self.traps, self.stop, self.echo = [], False, echo
        self.f = open(csv_path, "a", newline="", encoding="utf-8")
        self.w = csv.writer(self.f)
        self.w.writerow(["time", "from", "kind", "enterprise / trapOID", "generic", "specific", "catalog id", "form", "varbinds"])

    def run(self):
        while not self.stop:
            try:
                data, addr = self.sock.recvfrom(65535)
            except (socket.timeout, ConnectionResetError, OSError):
                continue
            now = time.time()
            try:
                t = parse_msg(data)
            except Exception as e:  # keep raw
                t = dict(kind="raw", vbs=[], error=str(e), hex=data.hex())
            t.update(time=now, src=addr[0])
            t["id"], t["form"] = classify(t) if t["kind"] in ("v1", "v2") else ("?", "undecoded")
            self.traps.append(t)
            vb = " | ".join("%s=%s" % (o, v) for o, _, v in t.get("vbs", []))
            head = t.get("enterprise") or next((v for o, _, v in t.get("vbs", []) if o == TRAP_OID), "")
            self.w.writerow([datetime.datetime.fromtimestamp(now).isoformat(timespec="milliseconds"), addr[0], t["kind"],
                             head, t.get("generic", ""), t.get("specific", ""), t["id"], t["form"], vb])
            self.f.flush()
            if self.echo:
                print("    << TRAP %s from %s: %s %s/%s  [%s, %s]" % (
                    time.strftime("%H:%M:%S"), addr[0], head, t.get("generic", ""), t.get("specific", ""), t["id"], t["form"]),
                    flush=True)

    def since(self, t0, ids=None):
        return [t for t in self.traps if t["time"] >= t0 and (ids is None or t["id"] in ids)]

    def wait(self, t0, ids, timeout):
        end = time.time() + timeout
        while time.time() < end:
            hit = self.since(t0, ids)
            if hit:
                return hit
            time.sleep(0.2)
        return []


# ====================================================================== runner
class Ctx:
    def __init__(self, a, client, out):
        self.a, self.c, self.out = a, client, out
        self.results, self.values, self.hook, self.listener = [], {}, None, None
        self.ts = a.time_scale

    def add(self, tid, ref, name, result, detail="", value="", ms="", rfc=""):
        self.results.append(dict(time=time.strftime("%H:%M:%S"), id=tid, ref=ref, name=name, result=result,
                                 detail=detail, value=value if value is not None else "", ms="%.0f" % ms if ms != "" else "",
                                 rfc=rfc))
        mark = {"PASS": "  ok ", "FAIL": " FAIL", "PARTIAL": " part", "WARN": " warn", "INFO": " info",
                "SKIP": " skip", "KNOWN": " know"}.get(result, result)
        print("[%s] %-7s %-38s %s%s" % (mark, tid, name[:38], detail[:110], ("  = %s" % str(value)[:40]) if value not in ("", None) else ""),
              flush=True)

    def ask(self, prompt, action=None, default="y"):
        if self.a.yes or self.hook:
            if self.hook and action:
                self.hook(action)
            return default
        while True:
            ans = input("\n>>> %s\n    [y = done/go, n = no, s = skip] : " % prompt).strip().lower() or default
            if ans[:1] in "yns":
                return ans[:1]

    def sleep(self, s):
        time.sleep(max(0.0, s * self.ts))


def want(ctx, tid):
    only = ctx.a.only
    return not only or any(tid == o or tid.startswith(o + "-") or (o.endswith("*") and tid.startswith(o[:-1])) for o in only)


# ---------------------------------------------------------------- G: reads
def group_g(ctx):
    print("\n== G  GET every catalogued object (%d)" % len(cat.O))
    for i, o in enumerate(cat.O, 1):
        tid = "G-%d" % i
        if not want(ctx, tid) and not want(ctx, "G"):
            continue
        r = ctx.c.get(o["oid"])
        chk, name, ref = o["check"], o["name"], o["oid"]
        if r.err:
            if chk.get("absent_ok") and r.err in ("noSuchName", "noSuchObject", "noSuchInstance"):
                ctx.add(tid, ref, name, "PASS", "not present now (%s) - allowed: %s" % (r.err, o["values"] or "table row"))
            else:
                ctx.add(tid, ref, name, "FAIL", "not served: %s" % r.err)
            continue
        ctx.values[o["oid"]] = r.val
        exp_tag = TYPE_TAG.get(o["type"])
        bad = []
        if exp_tag and r.tag != exp_tag:
            bad.append("type %s, catalog %s" % (TAGS.get(r.tag, hex(r.tag)), o["type"]))
        if "range" in chk and isinstance(r.val, int) and not chk["range"][0] <= r.val <= chk["range"][1]:
            bad.append("value %s outside %s..%s" % (r.val, chk["range"][0], chk["range"][1]))
        if "equals" in chk and r.val != chk["equals"]:
            bad.append("expected %s" % chk["equals"])
        if chk.get("equals_fw") and r.val != ctx.a.expect_fw:
            bad.append("agent %s, expected %s" % (r.val, ctx.a.expect_fw))
        if "prefix" in chk and not str(r.val).startswith(chk["prefix"]):
            bad.append("not under %s" % chk["prefix"])
        known = o["bench"].split()[0] if o["bench"] else ""
        if bad:
            ctx.add(tid, ref, name, "FAIL", "; ".join(bad), r.val, r.ms)
        elif known in ("DEFECT", "GAP"):
            ctx.add(tid, ref, name, "KNOWN", "served; open %s from bench: %s" % (known, o["note"][:80]), r.val, r.ms)
        else:
            ctx.add(tid, ref, name, "PASS", "%s %s" % (TAGS.get(r.tag, ""), o["units"]), r.val, r.ms)


# ---------------------------------------------------------------- K: walk coverage
def group_k(ctx):
    print("\n== K  walk coverage")
    known = {o["oid"] for o in cat.O}
    for n, (root, label) in enumerate((("1.3.6.1.2.1.33", "UPS-MIB"), (cat.PPC, "PPC-935"),
                                       ("1.3.6.1.4.1.574.10", "EnvMon 574"), ("1.3.6.1.4.1.1364.10", "EnvMon 1364")), 1):
        tid = "K-%d" % n
        if not want(ctx, tid) and not want(ctx, "K"):
            continue
        rows = ctx.c.walk(root)
        got = {r.oid for r in rows}
        dyn = lambda x: x.startswith(R + ".6.2.1.")  # alarm rows come and go
        extra = sorted((g for g in got - known if not dyn(g)), key=oid_key)
        missing = sorted((k for k in known if k.startswith(root + ".") and k not in got and not cat.by_oid()[k]["check"].get("absent_ok")),
                         key=oid_key)
        res = "PASS" if not extra and not missing else "WARN"
        ctx.add(tid, root, "walk " + label, res, "%d OIDs; not in catalog: %s; catalogued but not walked: %s" % (
            len(rows), ", ".join(extra[:8]) or "none", ", ".join(missing[:8]) or "none"), len(rows))
    if want(ctx, "K-5") or want(ctx, "K"):
        rows = ctx.c.walk(R + ".6.2.1.2")
        names = []
        for r in rows:
            n = int(str(r.val).rsplit(".", 1)[1]) if str(r.val).startswith(cat.WELL_KNOWN + ".") else None
            names.append("%s(%s)" % (cat.ALARM_NAME.get(n, r.val), n))
        n_present = ctx.c.get(R + ".6.1.0").val
        ok = n_present == len(rows)
        note = ""
        if any(x.startswith("upsAlarmBatteryBad") for x in names):
            note = "  (BatteryBad present: known bench defect if the battery is healthy)"
        ctx.add("K-5", R + ".6.2", "alarm table decode", "PASS" if ok else "FAIL",
                "upsAlarmsPresent=%s rows=%d: %s%s" % (n_present, len(rows), ", ".join(names) or "none", note), len(rows))


# ---------------------------------------------------------------- X: cross-checks
def group_x(ctx):
    print("\n== X  cross-checks")
    v = ctx.values
    g = lambda oid: v.get(oid) if oid in v else ctx.c.get(oid).val
    pairs = [
        ("X-1", "battery charge  PPC .2.2.1 = RFC 2.4", g(cat.PPC + ".2.2.1.0"), g(R + ".2.4.0"), lambda p, r: p == r),
        ("X-2", "minutes left    PPC .2.2.4 = RFC 2.3", g(cat.PPC + ".2.2.4.0"), g(R + ".2.3.0"), lambda p, r: p == r),
        ("X-3", "output volts    PPC .4.2.1 = 10 x RFC", g(cat.PPC + ".4.2.1.0"), g(R + ".4.4.1.2.1"), lambda p, r: abs(p - 10 * r) <= 10),
        ("X-4", "low-batt time   PPC .5.2.8 = 60 x RFC", g(cat.PPC + ".5.2.8.0"), g(R + ".9.7.0"), lambda p, r: p == 60 * r),
        ("X-5", "rated volts     PPC .5.2.1 = 10 x RFC", g(cat.PPC + ".5.2.1.0"), g(R + ".9.3.0"), lambda p, r: p == 10 * r),
        ("X-6", "agent version   PPC .1.2.4 = RFC 1.4", g(cat.PPC + ".1.2.4.0"), g(R + ".1.4.0"), lambda p, r: p == r),
        ("X-7", "model           PPC .1.1.1 = RFC 1.2", g(cat.PPC + ".1.1.1.0"), g(R + ".1.2.0"), lambda p, r: p == r),
    ]
    for tid, name, p, r, f in pairs:
        if not want(ctx, tid) and not want(ctx, "X"):
            continue
        try:
            ok = f(p, r)
        except Exception:
            ok = False
        ctx.add(tid, "", name, "PASS" if ok else "WARN", "PPC=%s RFC=%s" % (p, r))
    if want(ctx, "X-8") or want(ctx, "X"):
        src, pst = g(R + ".4.1.0"), g(cat.PPC + ".4.1.1.0")
        m = {3: 2, 5: 3, 4: 6, 2: 8}       # RFC source -> PPC upsBaseOutputStatus
        ctx.add("X-8", "", "output state    PPC .4.1.1 vs RFC 4.1", "PASS" if m.get(src) == pst else "WARN",
                "RFC %s(%s) -> PPC %s (expected %s)" % (src, SRC.get(src, "?"), pst, m.get(src, "?")))


# ---------------------------------------------------------------- A: access (safe)
def group_a(ctx):
    print("\n== A  access checks (no state change)")
    c = ctx.c
    if want(ctx, "A-1") or want(ctx, "A"):
        r = c.get(R + ".1.4.0", community="wrong-%d" % (time.time() % 1000), retries=0)
        ctx.add("A-1", "", "GET with a wrong community", "PASS" if r.err == "timeout" else "FAIL",
                "no reply (as Net-SNMP drops it)" if r.err == "timeout" else "answered: %r" % r)
    if want(ctx, "A-2") or want(ctx, "A"):
        r = c.set(R + ".2.1.0", 2)
        ok = r.err in ("noSuchName", "readOnly", "notWritable", "noAccess")
        ctx.add("A-2", R + ".2.1.0", "SET a read-only object (upsBatteryStatus)", "PASS" if ok else "FAIL",
                "rejected: %s" % r.err if ok else "accepted or odd reply: %r" % r, ms=r.ms)
    if want(ctx, "A-3") or want(ctx, "A"):
        r = c.set(R + ".8.2.0", "30")       # OCTET STRING to an INTEGER control: RESERVE1 type check
        ok = r.err in ("wrongType", "badValue")
        ctx.add("A-3", R + ".8.2.0", "SET wrong ASN type (string to 8.2.0)", "PASS" if ok else "FAIL",
                "rejected: %s" % r.err if ok else "reply %r" % r, ms=r.ms)
    if want(ctx, "A-4") or want(ctx, "A"):
        r = c.get(R + ".99.0")
        ok = r.err in ("noSuchName", "noSuchObject", "noSuchInstance")
        ctx.add("A-4", R + ".99.0", "GET an OID that does not exist", "PASS" if ok else "FAIL", str(r.err or r.val))
    if ctx.a.ro_community and (want(ctx, "A-5") or want(ctx, "A")):
        r = c.set(R + ".1.5.0", "rotest", community=ctx.a.ro_community)
        ok = r.err in ("noSuchName", "readOnly", "notWritable", "noAccess", "authorizationError")
        ctx.add("A-5", R + ".1.5.0", "SET with the read-only community", "PASS" if ok else "FAIL",
                "rejected: %s" % r.err if ok else "ACCEPTED - RO community can write: %r" % r)


# ---------------------------------------------------------------- W: writes
def group_w(ctx):
    print("\n== W  writes (restored afterwards)")
    c, n = ctx.c, 0
    for o in cat.O:
        kind = o["check"].get("rw")
        if not kind:
            continue
        if kind == "spinlock":                 # own ID so the W-n numbers in the spec stay put
            if want(ctx, "W-SL") or want(ctx, "W"):
                spinlock_test(ctx, o)
            continue
        n += 1
        tid = "W-%d" % n
        if not want(ctx, tid) and not want(ctx, "W"):
            continue
        orig = c.get(o["oid"])
        if orig.err:
            ctx.add(tid, o["oid"], o["name"], "FAIL", "cannot read before write: %s" % orig.err)
            continue
        if kind == "text":
            probe = "SNMPTEST-%04d" % (int(time.time()) % 10000)
            r = c.set(o["oid"], probe)
            back = c.get(o["oid"])
            c.set(o["oid"], orig.val if orig.val is not None else "")
            rest = c.get(o["oid"])
            ok = r.err is None and back.val == probe
            ctx.add(tid, o["oid"], "SET text " + o["name"], "PASS" if ok else "FAIL",
                    "set %s, read back %r, restored %s" % (r.err or "ok", back.val, "ok" if rest.val == orig.val else "NO (%r)" % rest.val),
                    orig.val, r.ms)
        else:   # same-value config write
            r = c.set(o["oid"], orig.val)
            back = c.get(o["oid"])
            res = "PASS" if r.err is None and back.val == orig.val else ("INFO" if r.err else "FAIL")
            ctx.add(tid, o["oid"], "SET same value " + o["name"], res,
                    "reply %s, read back %s (registered RW; ISR301 has no config path)" % (r.err or "noError", back.val), orig.val, r.ms)


def spinlock_test(ctx, o):
    """RFC 1628 upsTestSpinLock: SET with the value just read -> noError and the value goes up by one;
    SET with a stale value -> refused (inconsistentValue, or badValue in v1)."""
    c = ctx.c
    v0 = c.get(o["oid"])
    if v0.err or not isinstance(v0.val, int):
        ctx.add("W-SL", o["oid"], "SET spin lock upsTestSpinLock", "FAIL", "cannot read: %s" % (v0.err or v0.val))
        return
    r1 = c.set(o["oid"], v0.val)
    v1 = c.get(o["oid"])
    r2 = c.set(o["oid"], v0.val)          # now stale (if the first SET advanced it)
    inc = isinstance(v1.val, int) and v1.val == (v0.val + 1) % 2147483648
    stale_refused = r2.err is not None
    if r1.err:
        res, det = "FAIL", "SET with the current value %s was refused: %s" % (v0.val, r1.err)
    elif inc and stale_refused:
        res, det = "PASS", "current value %s accepted, now %s; stale value refused (%s)" % (v0.val, v1.val, r2.err)
    else:
        res = "PARTIAL"
        det = "current value %s accepted, read back %s (%s); stale value %s" % (
            v0.val, v1.val, "incremented" if inc else "NOT incremented as RFC 1628 requires",
            "refused (%s)" % r2.err if stale_refused else "ACCEPTED")
    ctx.add("W-SL", o["oid"], "SET spin lock upsTestSpinLock", res, det, v0.val, r1.ms)


# ---------------------------------------------------------------- C: controls
WATCH = [("src", R + ".4.1.0"), ("outV", R + ".4.4.1.2.1"), ("s82", R + ".8.2.0"), ("s83", R + ".8.3.0"),
         ("s84", R + ".8.4.0"), ("alarms", R + ".6.1.0"), ("test", R + ".7.3.0")]


def snapshot(ctx):
    try:
        es, ei, vbs, ms = ctx.c.request(0xA0, [(o, None) for _, o in WATCH], retries=0)
    except socket.timeout:
        return None
    if es:
        d = {}
        for k, o in WATCH:
            d[k] = ctx.c.get(o, retries=0).val
        return d
    return {k: v for (k, _), (_, _, v) in zip(WATCH, vbs)}


def is_off(s):
    return s is None or s.get("src") == 2 or (isinstance(s.get("outV"), int) and s["outV"] < OFF_V)


def watch(ctx, tid, seconds, stop=None):
    rows, t0 = [], time.time()
    end = t0 + seconds * ctx.ts
    with open(ctx.out / "control_watch.csv", "a", newline="") as f:
        w = csv.writer(f)
        while time.time() < end:
            s = snapshot(ctx)
            el = time.time() - t0
            rows.append((el, s))
            w.writerow([time.strftime("%H:%M:%S"), tid, "%.1f" % el] + ([s.get(k) for k, _ in WATCH] if s else ["no reply"]))
            if stop and stop(rows):
                break
            time.sleep(max(0.05, ctx.a.poll * ctx.ts))
    return rows


def summarize(rows):
    seq, last = [], object()
    for el, s in rows:
        st = "noreply" if s is None else "%s/%sV" % (SRC.get(s.get("src"), s.get("src")), s.get("outV"))
        if st != last:
            seq.append("%.0fs %s" % (el, st))
            last = st
    return " > ".join(seq[:8])


def group_c(ctx):
    print("\n== C  control functions (output affecting!)")
    c = ctx.c
    s0 = snapshot(ctx)
    if s0 is None:
        ctx.add("C-0", "", "precondition", "FAIL", "no SNMP reply - control tests not run")
        return
    if s0.get("src") == 5 and not ctx.a.allow_battery:
        ctx.add("C-0", "", "precondition", "FAIL", "UPS is ON BATTERY: a working PSD would turn the whole unit off. "
                "Restore AC or pass --allow-battery.")
        return
    ctx.add("C-0", "", "precondition", "INFO", "output %s, %s V, 8.2=%s 8.3=%s 8.4=%s" % (
        SRC.get(s0.get("src")), s0.get("outV"), s0.get("s82"), s0.get("s83"), s0.get("s84")))
    if not (ctx.a.yes or ctx.hook):
        if input("\nControl tests can turn the UPS output OFF.  Dummy load only.  Type YES to continue: ").strip() != "YES":
            ctx.add("C-0", "", "control tests", "SKIP", "operator did not confirm")
            return
    ctl = {d["id"]: d for d in cat.CONTROLS}
    order = ["C-1", "C-8", "C-7", "C-9", "C-10", "C-4", "C-3", "C-2", "C-6", "C-12", "C-11", "C-5", "C-13"]
    for tid in order:
        d = ctl[tid]
        if not want(ctx, tid) and not want(ctx, "C"):
            continue
        val = d["value"]
        enc = val if not isinstance(val, tuple) else val
        shown = val[1] if isinstance(val, tuple) else val
        q = "%s  %s = %s   (%s)\n    expect on the wire: %s ; DSP: %s\n    safety: %s" % (
            tid, d["oid"], shown, d["name"], d["frame"], d["dsp"], d["safety"])
        if ctx.ask("Run " + q, action="control:" + tid) != "y":
            ctx.add(tid, d["oid"], d["name"], "SKIP", "skipped by operator")
            continue
        before = snapshot(ctx) or {}
        r = c.set(d["oid"], enc)
        reply = r.err or "noError"
        # how long to watch and what counts as the expected effect
        if tid in ("C-2",):
            secs = ctx.a.psd_watch
            rows = watch(ctx, tid, secs, stop=lambda rs: is_off(rs[-1][1]))
            effect = any(is_off(s) for _, s in rows)
            if not effect:
                cr = c.set(d["oid"], -1)
                extra = "; output stayed on for %ds, safety cancel 8.2.0=-1 sent (%s)" % (secs, cr.err or "noError")
            else:
                extra = "; output OFF at %.0f s" % next(el for el, s in rows if is_off(s))
        elif tid in ("C-11",):
            rows = watch(ctx, tid, ctx.a.psd_watch, stop=lambda rs: is_off(rs[-1][1]))
            effect, extra = any(is_off(s) for _, s in rows), ""
            if not effect:
                c.set(R + ".8.2.0", -1)
                extra = "; no output-off, cancel 8.2.0=-1 sent"
        elif tid in ("C-6", "C-12"):
            dur = 10 if tid == "C-6" else 5
            rows = watch(ctx, tid, dur + 40, stop=lambda rs: any(s and s.get("src") != 3 for _, s in rs[:-1])
                         and rs[-1][1] and rs[-1][1].get("src") == 3)
            left = any((s is None) or s.get("src") != 3 or is_off(s) for _, s in rows)
            back = rows and rows[-1][1] and rows[-1][1].get("src") == 3
            effect, extra = bool(left and back), "" if left else "; output never left 'normal'"
        elif tid in ("C-5", "C-13"):
            was_off = is_off(before)
            rows = watch(ctx, tid, (10 if tid == "C-5" else 1) + 30, stop=lambda rs: not is_off(rs[-1][1]))
            on = not is_off(rows[-1][1]) if rows else False
            effect = on if was_off else None
            extra = "" if was_off else "; output was already on, so only the SNMP reply is judged"
        elif tid in ("C-9", "C-10"):
            rows = watch(ctx, tid, 20)
            effect = any(s and s.get("test") == 5 for _, s in rows) if tid == "C-9" else None
            extra = "; upsTestResultsSummary seen: %s" % sorted({s.get("test") for _, s in rows if s})
        elif tid == "C-3":
            rows = watch(ctx, tid, 8)
            effect, extra = not any(is_off(s) for _, s in rows), ""
        elif tid == "C-4":
            rows = []
            effect, extra = None, ""
        else:                                    # C-1, C-7, C-8 : read-back
            rows = []
            ctx.sleep(1.5)
            rb = c.get(d["oid"]).val
            want_v = {"C-1": 1, "C-7": 1, "C-8": 2}[tid]
            effect, extra = rb == want_v, "; read-back %s (want %s)" % (rb, want_v)
        frame = ""
        if ctx.a.ask_frame and not ctx.hook:
            fa = ctx.ask("Did the sniffer show %s on the module TX line (and a ^1 back)?" % d["frame"], default="s")
            frame = {"y": "frame seen", "n": "NO frame", "s": ""}[fa]
        if tid == "C-4":
            res = "PASS" if r.err in ("badValue", "wrongValue") else "FAIL"
            det = "reply %s (RFC 1628 range 1..999 -> expect badValue)" % reply
        else:
            ok_reply = r.err is None
            if effect is None:
                res = "PASS" if ok_reply else "FAIL"
            elif ok_reply and effect:
                res = "PASS"
            elif ok_reply or effect:
                res = "PARTIAL"
            else:
                res = "FAIL"
            det = "SNMP %s in %.0f ms; effect %s%s" % (reply, r.ms, {True: "yes", False: "NO", None: "n/a"}[effect], extra)
        if rows:
            det += "; " + summarize(rows)
        if frame:
            det += "; " + frame
            if frame == "NO frame" and res == "PASS":
                res = "PARTIAL"
        ctx.add(tid, d["oid"], d["name"], res, det, shown, r.ms, rfc="bench: " + d["bench"])
        # get the output back before the next test
        s = snapshot(ctx)
        if is_off(s) and tid not in ("C-11", "C-2"):
            ctx.ask("Output is OFF after %s. Restore it (front panel ON, or wait for auto-restart), then continue." % tid,
                    action="restore")


# ---------------------------------------------------------------- T: traps
TRAP_STEPS = [
    ("T-4", "Remove AC input to the UPS (open its input breaker). Leave the load on.", "ac-off", ["T-4"], 60,
     [R + ".2.3.0", R + ".2.2.0", R + ".9.7.0"], None),
    ("T-7", "Restore AC input.", "ac-on", ["T-7"], 90, [R + ".6.2.1.1", R + ".6.2.1.2"], 2),
    ("T-3", "iSite web page, Network / SNMP settings: press Save (no change needed).", "save-snmp", ["T-3"], 60, [], None),
    ("T-1", "Reboot the iSite PRO module (web page Reboot, or unplug the module for 5 s). Wait for it to come back.",
     "reboot", ["T-1"], 300, [], None),
    ("T-6", "Optional: raise any other UPS alarm (e.g. overload > 100 %). Answer s to skip.", "alarm", ["T-6"], 120,
     [R + ".6.2.1.1", R + ".6.2.1.2"], None),
]


def out_traps(ctx):
    r = ctx.c.get("1.3.6.1.2.1.11.29.0", retries=2)
    return r.val if not r.err else None


def group_t(ctx):
    print("\n== T  traps (listener %s:%d)" % (ctx.a.trap_bind or "0.0.0.0", ctx.a.trap_port))
    L = ctx.listener
    tsum = {d["id"]: d for d in cat.TRAPS}
    for tid, prompt, action, ids, timeout, vbs_need, alarm_no in TRAP_STEPS:
        if not want(ctx, tid) and not want(ctx, "T"):
            continue
        n0 = out_traps(ctx)
        t0 = time.time()
        if ctx.ask(prompt, action=action) != "y":
            ctx.add(tid, "", tsum[tid]["name"], "SKIP", "operator skipped")
            continue
        hits = L.wait(t0, ids, timeout * (1 if ctx.hook is None else ctx.ts * 20))
        time.sleep(1.0 if ctx.hook is None else 0.2)
        n1 = None
        for _ in range(int(60 / max(ctx.ts * 20, 0.05)) if tid == "T-1" else 1):   # module may still be booting
            n1 = out_traps(ctx)
            if n1 is not None:
                break
        others = [t for t in L.since(t0) if t not in hits]
        sent = (n1 - n0) if (n0 is not None and n1 is not None and n1 >= n0) else None
        if not hits:
            why = ""
            if sent:
                why = " - module counter snmpOutTraps rose by %d, so traps were SENT but did not reach this PC " \
                      "(trap receiver IP on the module? firewall UDP %d?)" % (sent, ctx.a.trap_port)
            elif tid == "T-1":
                why = " (counter resets on reboot)"
            ctx.add(tid, "", tsum[tid]["name"], "FAIL", "no %s trap within %ds%s; other traps: %s" % (
                tsum[tid]["name"], timeout, why, ", ".join("%s(%s)" % (t["id"], t["form"]) for t in others) or "none"), sent)
            continue
        t = hits[0]
        oids = [o for o, _, _ in t["vbs"]]
        miss = [v for v in vbs_need if not any(o == v or o.startswith(v + ".") for o in oids)]
        alarm = ""
        if alarm_no:
            descr = [v for o, _, v in t["vbs"] if o.startswith(R + ".6.2.1.2")]
            if descr and not str(descr[0]).endswith(".%d" % alarm_no):
                miss.append("upsAlarmDescr %s (want %s.%d)" % (descr[0], cat.WELL_KNOWN, alarm_no))
            alarm = " alarm=%s" % (cat.ALARM_NAME.get(int(str(descr[0]).rsplit(".", 1)[1]), descr[0]) if descr else "?")
        lat = t["time"] - t0
        rfc = "conforms" if "RFC" in t["form"] or tid in ("T-1",) else \
            "NOT RFC 1628: %s; RFC expects %s" % (t["form"], tsum[tid]["rfc_form"])
        res = "PASS" if not miss else "PARTIAL"
        ctx.add(tid, t.get("enterprise", ""), tsum[tid]["name"], res,
                "received %.1f s after the prompt; %s/%s%s; varbinds %s%s; also seen: %s" % (
                    lat, t.get("generic", ""), t.get("specific", ""), alarm, "complete" if not miss else "MISSING " + ", ".join(miss),
                    "; snmpOutTraps +%s" % sent if sent is not None else "",
                    ", ".join("%s" % x["id"] for x in others) or "none"), len(t["vbs"]), lat * 1000, rfc=rfc)
    # anything else that arrived during the run
    seen = sorted({t["id"] for t in L.traps})
    ctx.add("T-0", "", "all traps received this run", "INFO", "%d traps: %s (see traps.csv)" % (len(L.traps), ", ".join(seen) or "none"))


# ====================================================================== report
def write_report(ctx, started):
    with open(ctx.out / "results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["time", "id", "ref", "name", "result", "detail", "value", "ms", "rfc"])
        w.writeheader()
        w.writerows(ctx.results)
    cnt = {}
    for r in ctx.results:
        cnt[r["result"]] = cnt.get(r["result"], 0) + 1
    lines = ["# ISR301 SNMP function test - %s" % started.strftime("%Y-%m-%d %H:%M"), "",
             "Host %s, community %s, %s, expected agent %s. Catalog: isitepro_oid_catalog.py (fw %s)." % (
                 ctx.a.host, ctx.a.community, "v2c" if ctx.a.v2c else "v1", ctx.a.expect_fw, cat.FW_VERSION), "",
             "Totals: " + ", ".join("%s %d" % kv for kv in sorted(cnt.items())), "",
             "KNOWN = served, but an open defect/gap from the 11-16..11-25 bench logs (see the spec, section 7).", "",
             "| ID | Function | Result | Detail | Value |", "|---|---|---|---|---|"]
    for r in ctx.results:
        det = r["detail"] + (" **RFC:** " + r["rfc"] if r["rfc"] else "")
        lines.append("| %s | %s | %s | %s | %s |" % (r["id"], r["name"], r["result"], det.replace("|", "/"),
                                                    str(r["value"]).replace("|", "/")[:40]))
    (ctx.out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\nTotals: " + ", ".join("%s %d" % kv for kv in sorted(cnt.items())))
    print("Report: %s" % (ctx.out / "report.md"))


# ====================================================================== mock agent (self-test)
class Mock(threading.Thread):
    """Behaves like the bench findings for agent 28060/28062 (see catalog 'bench')."""
    RW_COMMUNITY, RO_COMMUNITY = "rwtest", "rotest"

    def __init__(self, trap_port):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.2)
        self.trap_port, self.stop, self.t0 = trap_port, False, time.time()
        self.db, self.rw = {}, {}
        defaults = {"upsBatteryStatus": 2, "upsEstimatedChargeRemaining": 100, "upsEstimatedMinutesRemaining": 75,
                    "upsBatteryVoltage": 2040, "upsBatteryTemperature": 25, "upsInputNumLines": 1, "upsOutputNumLines": 1,
                    "upsInputFrequency.1": 600, "upsInputVoltage.1": 120, "upsOutputSource": 3, "upsOutputFrequency": 600,
                    "upsOutputVoltage.1": 240, "upsOutputPower.1": 200, "upsOutputPercentLoad.1": 7, "upsAlarmsPresent": 1,
                    "upsTestResultsSummary": 6, "upsConfigInputVoltage": 240, "upsConfigInputFreq": 600,
                    "upsConfigOutputVoltage": 240, "upsConfigOutputFreq": 600, "upsConfigOutputVA": 3000,
                    "upsConfigOutputPower": 3000, "upsConfigLowBattTime": 30, "upsConfigAudibleStatus": 1,
                    "upsConfigLowVoltageTransferPoint": 108, "upsConfigHighVoltageTransferPoint": 264,
                    "upsSmartBatteryCapacity": 100, "upsSmartBatteryRunTimeRemaining": 75, "upsSmartOutputVoltage": 2400,
                    "upsSmartConfigLowBatteryRunTime": 1800, "upsSmartConfigRatedOutputVoltage": 2400, "upsBaseOutputStatus": 2,
                    "upsIdentModel": "FA11000", "upsBaseIdentModel": "FA11000", "sysObjectID": cat.SYSOID,
                    "upsIdentAgentSoftwareVersion": cat.FW_VERSION, "upsSmartIdentAgentFirmwareRevision": cat.FW_VERSION,
                    "upsTestId": cat.TEST_IDS + ".1", "snmpEnableAuthenTraps": 2, "upsTestSpinLock": 1, "upsBatteryCurrent": 0}
        for o in cat.O:
            if o["check"].get("absent_ok") and "upsAlarm" not in o["name"]:
                continue
            t = TYPE_TAG[o["type"]]
            v = defaults.get(o["name"])
            if v is None:
                v = "x" if t == 0x04 else (cat.TEST_IDS + ".1" if t == 0x06 else (1 if "(constant 1)" in o["prop"] else 0))
            self.db[o["oid"]] = (t, v)
            self.rw[o["oid"]] = o["access"] == "RW"
        self.db[R + ".6.2.1.2.1"] = (0x06, cat.WELL_KNOWN + ".1")
        self.db[R + ".6.2.1.1.1"] = (0x02, 1)
        self.db["1.3.6.1.2.1.11.29.0"] = (0x41, 0)
        self.keys = sorted(self.db, key=oid_key)

    def trap(self, ent, gen, spec, binds):
        self.db["1.3.6.1.2.1.11.29.0"] = (0x41, self.db["1.3.6.1.2.1.11.29.0"][1] + 1)
        pkt = build_v1_trap("public", ent, "127.0.0.1", gen, spec, int((time.time() - self.t0) * 100), binds)
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(pkt, ("127.0.0.1", self.trap_port))

    def action(self, name):
        if name == "ac-off":
            self.db[R + ".4.1.0"] = (0x02, 5)
            self.trap(cat.NS_ENT, 6, 1, [(R + ".2.3.0", 70), (R + ".2.2.0", 3), (R + ".9.7.0", 30)])
        elif name == "ac-on":
            self.db[R + ".4.1.0"] = (0x02, 3)
            self.trap(cat.NS_ENT, 6, 4, [(R + ".6.2.1.1.2", 2), (R + ".6.2.1.2.2", ("oid", cat.WELL_KNOWN + ".2"))])
        elif name == "save-snmp":
            self.trap(cat.NS_ENT, 6, 3, [])
        elif name == "reboot":
            self.db["1.3.6.1.2.1.11.29.0"] = (0x41, 0)
            self.trap(cat.SYSOID, 0, 0, [])
        elif name == "alarm":
            self.trap(cat.NS_ENT, 6, 3, [(R + ".6.2.1.1.3", 3), (R + ".6.2.1.2.3", ("oid", cat.WELL_KNOWN + ".8"))])

    def _reboot_sim(self, hold):
        """output on bypass for 'hold' wall-clock seconds, then back to normal"""
        self.db[R + ".4.1.0"] = (0x02, 4)
        threading.Timer(hold, lambda: self.db.__setitem__(R + ".4.1.0", (0x02, 3))).start()

    def handle(self, d):
        v1 = d["version"] == 0
        if d["community"] not in (self.RW_COMMUNITY, self.RO_COMMUNITY):
            return None
        out, es, ei = [], 0, 0
        for n, (o, t, val) in enumerate(d["vbs"], 1):
            if d["tag"] == 0xA0:
                if o in self.db:
                    out.append((o, ("tag",) + self.db[o]))
                else:
                    if v1:
                        es, ei = 2, n
                    out.append((o, ("tag", 0x80, None)))
            elif d["tag"] == 0xA1:
                k = next((k for k in self.keys if oid_key(k) > oid_key(o)), None)
                if k is None:
                    if v1:
                        es, ei = 2, n
                    out.append((o, ("tag", 0x82, None)))
                else:
                    out.append((k, ("tag",) + self.db[k]))
            else:                                     # SET
                out.append((o, ("tag", t, val)))
                if o not in self.db or not self.rw.get(o) or d["community"] == self.RO_COMMUNITY:
                    es, ei = (2 if v1 else 17), n
                elif self.db[o][0] != t:
                    es, ei = (3 if v1 else 7), n
                elif o == R + ".7.2.0":                         # spin lock as RFC 1628 says
                    if val != self.db[o][1]:
                        es, ei = (3 if v1 else 12), n
                    else:
                        self.db[o] = (t, (val + 1) % 2147483648)
                elif o == R + ".8.3.0":
                    es, ei = 3, n                                  # bench: badValue, nothing sent
                elif o == R + ".8.4.0":
                    self._reboot_sim(0.9)
                    time.sleep(0.6)
                    es, ei = 3, n                                  # bench: sent, DSP ^1, SNMP badValue
                elif o == cat.PPC + ".6.2.2.0" and val == 2:
                    self._reboot_sim(0.3)
                elif o in (R + ".8.1.0", R + ".8.2.0", R + ".7.1.0") or o.startswith(cat.PPC):
                    pass                                           # bench: noError, nothing happens, reads 0
                else:
                    self.db[o] = (t, val)
        return build_msg(d["version"], d["community"], 0xA2, d["rid"], es, ei, out)

    def run(self):
        while not self.stop:
            try:
                data, addr = self.sock.recvfrom(65535)
            except (socket.timeout, OSError):
                continue
            try:
                rep = self.handle(parse_msg(data))
            except Exception as e:
                print("mock error", e)
                rep = None
            if rep:
                self.sock.sendto(rep, addr)


def selftest(a):
    a.host, a.community, a.ro_community, a.v2c, a.bind = "127.0.0.1", Mock.RW_COMMUNITY, Mock.RO_COMMUNITY, False, None
    a.writes = a.control = a.traps = a.yes = True
    a.trap_bind, a.time_scale, a.psd_watch, a.poll, a.timeout = "127.0.0.1", 0.03, 60, 1.0, 0.6
    a.out = a.out or str(Path(__import__("tempfile").gettempdir()) / "isr_snmp_selftest")
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    a.trap_port = probe.getsockname()[1]
    probe.close()
    m = Mock(a.trap_port)
    m.start()
    a.port = m.port
    ctx = run(a, hook=m.action)
    m.stop = True
    res = {r["id"]: r["result"] for r in ctx.results}
    expect = {"A-1": "PASS", "A-2": "PASS", "A-3": "PASS", "A-4": "PASS", "A-5": "PASS", "K-5": "PASS", "X-3": "PASS",
              "X-4": "PASS", "X-8": "PASS", "C-1": "PARTIAL", "C-2": "PARTIAL", "C-3": "PASS", "C-4": "FAIL", "C-5": "FAIL",
              "C-6": "PARTIAL", "C-12": "PASS", "C-11": "PARTIAL", "T-4": "PASS", "T-7": "PASS", "T-3": "PASS",
              "T-1": "PASS", "T-6": "PASS", "W-1": "PASS"}
    bad = {k: (res.get(k), v) for k, v in expect.items() if res.get(k) != v}
    gfail = [r["id"] for r in ctx.results if r["id"].startswith("G-") and r["result"] == "FAIL"]
    rfc = [r for r in ctx.results if r["id"] == "T-4"][0]["rfc"]
    print("\nself-test: %d results; mismatches %s; G fails %s; T-4 rfc note: %s" % (len(ctx.results), bad or "none", gfail or "none", rfc))
    ok = not bad and not gfail and rfc.startswith("NOT RFC")
    print("SELFTEST", "PASS" if ok else "FAIL")
    return 0 if ok else 1


# ====================================================================== main
def run(a, hook=None):
    started = datetime.datetime.now()
    out = Path(a.out) if a.out else HERE / "function_test_logs" / started.strftime("run_%Y%m%d_%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    c = Client(a.host, a.port, a.community, a.v2c, a.timeout, 1, a.bind)
    ctx = Ctx(a, c, out)
    ctx.hook = hook
    print("ISR301 SNMP function test -> %s:%d community '%s' %s%s   logs: %s" % (
        a.host, a.port, a.community, "v2c" if a.v2c else "v1", (" from " + a.bind) if a.bind else "", out))
    probe = c.get(R + ".1.4.0", retries=2)
    if probe.err:
        print("No SNMP answer (%s). Check host, community, --bind (the module locks the community to a source IP)." % probe.err)
        ctx.add("P-0", "", "agent reachable", "FAIL", probe.err)
        write_report(ctx, started)
        return ctx
    ctx.add("P-0", R + ".1.4.0", "agent reachable", "PASS" if probe.val == a.expect_fw else "WARN",
            "agent %s%s" % (probe.val, "" if probe.val == a.expect_fw else " (spec written for %s)" % a.expect_fw), probe.val, probe.ms)
    if a.traps:
        try:
            ctx.listener = TrapListener(a.trap_bind, a.trap_port, out / "traps.csv")
            ctx.listener.start()
        except OSError as e:
            print("Cannot listen on UDP %d (%s): close isr_snmp_monitor / ups_sim_app trap listeners, run as admin "
                  "or pick --trap-port." % (a.trap_port, e))
            a.traps = False
    try:
        for flag, fn in (("G", group_g), ("K", group_k), ("X", group_x), ("A", group_a)):
            if not a.only or any(o.startswith(flag) for o in a.only):
                fn(ctx)
        if a.writes:
            group_w(ctx)
        if a.control:
            group_c(ctx)
        if a.traps:
            group_t(ctx)
    except KeyboardInterrupt:
        print("\ninterrupted - writing what we have")
    finally:
        if ctx.listener:
            ctx.listener.stop = True
        write_report(ctx, started)
    return ctx


def main():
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
    ap.add_argument("--community", default=cfg.get("community", "public"), help="read-write community")
    ap.add_argument("--ro-community", default=cfg.get("ro_community") or None, help="a read-only community, for test A-5")
    ap.add_argument("--v2c", action="store_true", help="SNMP v2c (default v1, as the bench used)")
    ap.add_argument("--bind", default=cfg.get("bind") or cfg.get("snmp_bind"), help="local source IP")
    ap.add_argument("--timeout", type=float, default=2.5)
    ap.add_argument("--expect-fw", default=cat.FW_VERSION)
    ap.add_argument("--only", help="comma list of test IDs or groups, e.g. G,A or C-2,C-3 or T-4")
    ap.add_argument("--writes", action="store_true", help="group W (restores what it changes)")
    ap.add_argument("--control", action="store_true", help="group C (UPS output goes off!)")
    ap.add_argument("--allow-battery", action="store_true", help="allow control tests while on battery")
    ap.add_argument("--psd-watch", type=int, default=60, help="seconds to wait for output-off after PSD (C-2, C-11)")
    ap.add_argument("--poll", type=float, default=1.0, help="seconds between status polls during C tests")
    ap.add_argument("--ask-frame", action="store_true", help="ask after each C test whether the sniffer saw the frame")
    ap.add_argument("--traps", action="store_true", help="group T with the trap receiver")
    ap.add_argument("--trap-bind", default=cfg.get("trap_bind") or cfg.get("bind"))
    ap.add_argument("--trap-port", type=int, default=int(cfg.get("trap_port", 162)))
    ap.add_argument("--yes", action="store_true", help="answer every prompt 'y' (unattended; still needs --control)")
    ap.add_argument("--time-scale", type=float, default=1.0, help=argparse.SUPPRESS)
    ap.add_argument("--out", help="log folder")
    ap.add_argument("--selftest", action="store_true", help="offline test against a mock 28062 agent")
    a = ap.parse_args()
    a.only = [x.strip().upper() for x in a.only.split(",")] if a.only else []
    if a.selftest:
        return selftest(a)
    if not a.host:
        ap.error("--host is required (no monitor_settings.json)")
    ctx = run(a)
    return 1 if any(r["result"] == "FAIL" for r in ctx.results) else 0


if __name__ == "__main__":
    sys.exit(main())

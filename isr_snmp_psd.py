#!/usr/bin/env python
"""ISR301 delayed-shutdown (PSD) bench test over SNMP.  Standard library only.

SNMP v1/v2c client (GET / GETNEXT / SET) plus a timed test of
upsShutdownAfterDelay (RFC 1628) = firmware command PSD in FW00509F.

  python isr_snmp_psd.py --host 192.168.1.50 --community private status
  python isr_snmp_psd.py --host 192.168.1.50 --community private walk
  python isr_snmp_psd.py --host 192.168.1.50 --community private psd 30
  python isr_snmp_psd.py --host 192.168.1.50 --community private abort 30 10
  python isr_snmp_psd.py --host 192.168.1.50 --community private start 5
  python isr_snmp_psd.py selftest          (offline check of the encoder + a mock agent)

Run the real test on AC with a dummy load.  Not on battery: PSD on battery escalates
to a full shutdown and the unit goes dark.
"""
import argparse, csv, datetime, socket, sys, threading, time


# ------------------------------------------------------------------ BER
def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, body):
    return bytes([tag]) + _len(len(body)) + body


def enc_int(v):
    n = max(1, (v.bit_length() + 8) // 8)
    return tlv(0x02, v.to_bytes(n, "big", signed=True))


def enc_oid(s):
    p = [int(x) for x in s.strip(".").split(".")]
    out = bytes([40 * p[0] + p[1]])
    for x in p[2:]:
        c = [x & 0x7F]
        x >>= 7
        while x:
            c.append(0x80 | (x & 0x7F))
            x >>= 7
        out += bytes(reversed(c))
    return tlv(0x06, out)


def dec_oid(b):
    p = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            p.append(v)
            v = 0
    return ".".join(map(str, p))


def read_tlv(b, i=0):
    tag = b[i]
    ln = b[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[i:i + n], "big")
        i += n
    return tag, b[i:i + ln], i + ln


def dec_val(tag, body):
    if tag == 0x02:
        return int.from_bytes(body, "big", signed=True)
    if tag in (0x41, 0x42, 0x43, 0x46):          # counter / gauge / ticks
        return int.from_bytes(body, "big")
    if tag == 0x04:
        return body.decode("latin1")
    if tag == 0x06:
        return dec_oid(body)
    if tag == 0x05:
        return None
    if tag in (0x80, 0x81, 0x82):
        return "noSuchObject/Instance/EndOfMib"
    return body.hex()


def enc_val(v):
    return enc_int(v) if isinstance(v, int) else tlv(0x04, str(v).encode())


PDU = {"get": 0xA0, "next": 0xA1, "set": 0xA3}


def build(kind, community, rid, binds, v2c):
    vb = b"".join(
        tlv(0x30, enc_oid(o) + (enc_val(v) if v is not None else tlv(0x05, b""))) for o, v in binds)
    pdu = tlv(PDU[kind], enc_int(rid) + enc_int(0) + enc_int(0) + tlv(0x30, vb))
    return tlv(0x30, enc_int(1 if v2c else 0) + tlv(0x04, community.encode()) + pdu)


def parse(pkt):
    _, msg, _ = read_tlv(pkt)
    _, _, i = read_tlv(msg)                      # version
    _, _, i = read_tlv(msg, i)                   # community
    _, pdu, _ = read_tlv(msg, i)
    _, rid, j = read_tlv(pdu)
    _, es, j = read_tlv(pdu, j)
    _, ei, j = read_tlv(pdu, j)
    _, vbs, _ = read_tlv(pdu, j)
    out, k = [], 0
    while k < len(vbs):
        _, vb, k = read_tlv(vbs, k)
        _, ob, m = read_tlv(vb)
        t, vv, _ = read_tlv(vb, m)
        out.append((dec_oid(ob), dec_val(t, vv)))
    return (int.from_bytes(rid, "big", signed=True), int.from_bytes(es, "big"),
            int.from_bytes(ei, "big"), out)


# ------------------------------------------------------------------ client
ERR = {0: "ok", 1: "tooBig", 2: "noSuchName", 3: "badValue", 4: "readOnly", 5: "genErr",
       6: "noAccess", 7: "wrongType", 8: "wrongLength", 9: "wrongEncoding", 10: "wrongValue",
       11: "noCreation", 12: "inconsistentValue", 13: "resourceUnavailable",
       14: "commitFailed", 15: "undoFailed", 16: "authorizationError", 17: "notWritable",
       18: "inconsistentName"}


class Snmp:
    def __init__(self, host, port, community, v2c, timeout=3.0, bind=None):
        self.addr = (host, port)
        self.c = community
        self.v2c = v2c
        self.rid = int(time.time()) & 0xFFFFFF
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)
        if bind:
            self.sock.bind((bind, 0))

    hook = None          # optional callable(event, kind, info...) used by the monitor console

    def req(self, kind, binds):
        self.rid += 1
        pkt = build(kind, self.c, self.rid, binds, self.v2c)
        self.sock.sendto(pkt, self.addr)
        t0 = time.time()
        if self.hook:
            self.hook("tx", kind, binds, pkt)
        while True:
            try:
                data, _ = self.sock.recvfrom(65535)
            except socket.timeout:
                if self.hook:
                    self.hook("timeout", kind, binds, time.time() - t0)
                raise
            rid, es, ei, vbs = parse(data)
            if rid == self.rid:
                if self.hook:
                    self.hook("rx", kind, (es, ei, vbs), data, time.time() - t0)
                return es, ei, vbs

    def get(self, oid):
        es, ei, v = self.req("get", [(oid, None)])
        return v[0][1] if es == 0 and v else "<%s>" % ERR.get(es, es)

    def set(self, oid, val, tries=4):
        for n in range(tries):
            try:
                return self.req("set", [(oid, val)])
            except socket.timeout:
                print("  (no reply to SET, retry %d)" % (n + 1))
        raise socket.timeout()

    def walk(self, root):
        cur = root
        while True:
            es, ei, v = self.req("next", [(cur, None)])
            if es or not v or not v[0][0].startswith(root + ".") \
                    or v[0][1] == "noSuchObject/Instance/EndOfMib":
                return
            cur = v[0][0]
            yield v[0]


# ------------------------------------------------------------------ RFC 1628 UPS-MIB
B = "1.3.6.1.2.1.33.1."
OID = dict(
    model=B + "1.2.0", battStatus=B + "2.1.0", secOnBatt=B + "2.2.0", minRemain=B + "2.3.0",
    battV=B + "2.5.0", inV=B + "3.3.1.3.1", outSource=B + "4.1.0", outV=B + "4.4.1.2.1",
    outLoad=B + "4.4.1.5.1", shutType=B + "8.1.0", shutAfter=B + "8.2.0",
    startAfter=B + "8.3.0", reboot=B + "8.4.0", autoRestart=B + "8.5.0")
SRC = {1: "other", 2: "none(OFF)", 3: "normal(AC)", 4: "bypass", 5: "battery",
       6: "booster", 7: "reducer"}
MISS = [0, 0.0]     # consecutive timeouts, elapsed s of the first
LOST = [None]       # elapsed s when SNMP replies stopped
OFF_V = 20          # output below this many volts counts as OFF


def snap(c):
    src = c.get(OID["outSource"])
    return dict(src=src, srcname=SRC.get(src, src), outV=c.get(OID["outV"]),
                load=c.get(OID["outLoad"]), inV=c.get(OID["inV"]), onBatt=c.get(OID["secOnBatt"]))


def is_off(s):
    if s["srcname"] == "NO REPLY":
        return MISS[0] >= 3          # three misses in a row = dead
    return s["src"] == 2 or (isinstance(s["outV"], int) and s["outV"] < OFF_V)


def timed_poll(c, t0, limit, log, stop_when_off=True):
    """Poll ~1 Hz. Returns the elapsed seconds at which the output went off, else None."""
    off_at = None
    while time.time() - t0 < limit:
        t = time.time()
        try:
            s = snap(c)
            MISS[0] = 0
        except socket.timeout:       # the module skips a poll now and then while it talks to the UPS
            MISS[0] += 1
            if MISS[0] == 1:
                MISS[1] = t - t0
            s = dict(src=None, srcname="NO REPLY", outV=None, load=None, inV=None, onBatt=None)
            if MISS[0] >= 3 and LOST[0] is None:
                LOST[0] = MISS[1]
        el = t - t0
        print("  t+%6.1fs  source=%-11s out=%s V  load=%s%%  in=%s V"
              % (el, s["srcname"], s["outV"], s["load"], s["inV"]))
        log.writerow([datetime.datetime.now().isoformat(timespec="milliseconds"), "%.2f" % el,
                      s["srcname"], s["outV"], s["load"], s["inV"]])
        if is_off(s) and off_at is None:
            off_at = el
            if stop_when_off:
                return off_at
        time.sleep(max(0, 1.0 - (time.time() - t)))
    return off_at


# ------------------------------------------------------------------ commands
def cmd_status(c, a):
    for k in ("model", "outSource", "outV", "outLoad", "inV", "battStatus", "secOnBatt",
              "minRemain", "shutType", "autoRestart"):
        v = c.get(OID[k])
        print("%-12s%-28s%s" % (k, OID[k], SRC.get(v, v) if k == "outSource" else v))


def cmd_walk(c, a):
    n = 0
    for o, v in c.walk(a.root):
        print(o, "=", v)
        n += 1
    print("%d objects under %s" % (n, a.root))


def open_log(name):
    f = open(name, "w", newline="")
    w = csv.writer(f)
    w.writerow(["time", "elapsed_s", "source", "outV", "load_pct", "inV"])
    return f, w


def precheck(c, force):
    s = snap(c)
    print("baseline:", s)
    if s["src"] == 5 and not force:
        sys.exit("Unit is on BATTERY. PSD on battery escalates to a full shutdown. "
                 "Use --force to override.")
    if is_off(s):
        sys.exit("Output is already off. Turn it on first (F1 / start command).")
    return s


def cmd_psd(c, a):
    precheck(c, a.force)
    c.sock.settimeout(2.5)
    f, w = open_log(a.log)
    if a.settype:
        print("set upsShutdownType = 1 (FW ignores it, SDA is a stub):",
              c.set(OID["shutType"], 1)[:2])
    print("SET upsShutdownAfterDelay = %d" % a.delay)
    t0 = time.time()
    es, ei, _ = c.set(OID["shutAfter"], a.delay)
    t_ack = time.time() - t0
    print("  reply: %s (index %s), ack in %.0f ms" % (ERR.get(es, es), ei, t_ack * 1000))
    if es:
        sys.exit("The module/FW rejected the SET.")
    off = timed_poll(c, t0, a.delay + a.margin, w)
    f.close()
    print()
    if off is None:
        print("RESULT: FAIL - output still on %.0f s after the SET" % (a.delay + a.margin))
    else:
        err = off - a.delay
        print("RESULT: output went off at t+%.1f s (delay %d s, error %+.1f s, "
              "poll resolution 1 s)" % (off, a.delay, err))
        print("PASS" if -1.5 <= err <= a.tol else "CHECK - outside +%.0f/-1.5 s window" % a.tol)
    if LOST[0] is not None:
        print("SNMP stopped replying at t+%.1f s (the unit/module lost power = full shutdown)" % LOST[0])
    print("Log:", a.log)


def cmd_abort(c, a):
    precheck(c, a.force)
    f, w = open_log(a.log)
    t0 = time.time()
    print("SET shutdown after %d s" % a.delay)
    print(" ", c.set(OID["shutAfter"], a.delay)[:2])
    timed_poll(c, t0, a.after, w, stop_when_off=False)
    print("SET upsShutdownAfterDelay = -1 (abort)")
    print(" ", c.set(OID["shutAfter"], -1)[:2])
    off = timed_poll(c, t0, a.delay + a.margin, w, stop_when_off=True)
    f.close()
    print("\nRESULT:", "FAIL - output went off after the abort"
          if off else "PASS - output stayed on past the original delay")


def cmd_start(c, a):
    print("SET upsStartupAfterDelay = %d" % a.delay)
    t0 = time.time()
    print(" ", c.set(OID["startAfter"], a.delay)[:2])
    f, w = open_log(a.log)
    ok = None
    while time.time() - t0 < a.delay + a.margin:
        s = snap(c)
        el = time.time() - t0
        print("  t+%6.1fs  source=%-11s out=%s V" % (el, s["srcname"], s["outV"]))
        if not is_off(s):
            ok = el
            break
        time.sleep(1)
    f.close()
    print("\nRESULT:", "output on at t+%.1f s" % ok if ok else "output did not come back")


# ------------------------------------------------------------------ self-test
def selftest(_a):
    # known-good v1 GET sysDescr.0 packet (community "public", request-id 1)
    want = bytes.fromhex("302602010004067075626c6963a019020101020100020100300e300c06082b060102010101000500")
    got = build("get", "public", 1, [("1.3.6.1.2.1.1.1.0", None)], False)
    assert got == want, got.hex()
    assert dec_oid(enc_oid("1.3.6.1.4.1.12345.7")[2:]) == "1.3.6.1.4.1.12345.7"
    assert dec_val(0x02, enc_int(-1)[2:]) == -1 and enc_int(999) == bytes.fromhex("020203e7")
    print("encoder ok (matches the reference packet)")

    # mock agent that behaves like the FW: PSD n counts down, then the output goes off
    st = dict(off_at=None)
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]

    def agent():
        while True:
            try:
                data, addr = srv.recvfrom(65535)
            except OSError:
                return
            _, msg, _ = read_tlv(data)
            _, _, i = read_tlv(msg)
            _, _, i = read_tlv(msg, i)
            tag, pdu, _ = read_tlv(msg, i)
            _, rid, j = read_tlv(pdu)
            _, _, j = read_tlv(pdu, j)
            _, _, j = read_tlv(pdu, j)
            _, vbs, _ = read_tlv(pdu, j)
            _, vb, _ = read_tlv(vbs)
            _, ob, m = read_tlv(vb)
            t, vv, _ = read_tlv(vb, m)
            oid = dec_oid(ob)
            off = st["off_at"] is not None and time.time() >= st["off_at"]
            if tag == 0xA3 and oid == OID["shutAfter"]:
                n = dec_val(t, vv)
                st["off_at"] = None if n < 0 else time.time() + n
                val = enc_int(n)
            elif oid == OID["outV"]:
                val = enc_int(0 if off else 120)
            elif oid == OID["outSource"]:
                val = enc_int(2 if off else 3)
            else:
                val = enc_int(1)
            body = tlv(0x30, tlv(0x30, enc_oid(oid) + val))
            srv.sendto(tlv(0x30, enc_int(0) + tlv(0x04, b"public") +
                           tlv(0xA2, enc_int(int.from_bytes(rid, "big")) + enc_int(0) +
                               enc_int(0) + body)), addr)

    threading.Thread(target=agent, daemon=True).start()

    class A:
        pass
    a = A()
    a.delay, a.margin, a.tol, a.force, a.settype, a.after = 4, 4, 2.5, False, False, 2
    a.log = "selftest_log.csv"
    c = Snmp("127.0.0.1", port, "public", False)
    print("--- mock psd 4 ---")
    cmd_psd(c, a)
    st["off_at"] = None                      # mock "power back on"
    print("--- mock abort (SET 4 s, abort at 2 s) ---")
    cmd_abort(c, a)
    srv.close()


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host")
    ap.add_argument("--port", type=int, default=161)
    ap.add_argument("--community", default="private",
                    help="must be a READ/WRITE community on the iSite PRO page")
    ap.add_argument("--v1", action="store_true", help="SNMP v1 (default v2c)")
    ap.add_argument("--bind", help="local source IP (must match the community source on the module)")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--settype", action="store_true", help="also SET upsShutdownType=1 first")
    ap.add_argument("--margin", type=float, default=15, help="extra seconds to keep polling")
    ap.add_argument("--tol", type=float, default=4.0,
                    help="late tolerance in s (module poll latency)")
    ap.add_argument("--log", default=None)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    sub.add_parser("selftest")
    w = sub.add_parser("walk")
    w.add_argument("root", nargs="?", default="1.3.6.1.2.1.33")
    p = sub.add_parser("psd")
    p.add_argument("delay", type=int, help="1-999 s")
    q = sub.add_parser("abort")
    q.add_argument("delay", type=int)
    q.add_argument("after", type=float, help="abort this many s after the SET")
    s = sub.add_parser("start")
    s.add_argument("delay", type=int, help="1-30000 s")
    a = ap.parse_args()
    if a.cmd == "selftest":
        return selftest(a)
    if not a.host:
        ap.error("--host is required")
    a.log = a.log or "psd_%s_%s.csv" % (a.cmd, datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
    if a.cmd == "psd" and not 1 <= a.delay <= 999:
        ap.error("FW accepts PSD 1..999 s (0 is rejected by the FW)")
    c = Snmp(a.host, a.port, a.community, not a.v1, bind=a.bind)
    try:
        dict(status=cmd_status, walk=cmd_walk, psd=cmd_psd, abort=cmd_abort,
             start=cmd_start)[a.cmd](c, a)
    except socket.timeout:
        sys.exit("No SNMP reply (timeout). Check IP, community, port 161 and that SNMP is "
                 "enabled on the module.")


if __name__ == "__main__":
    main()

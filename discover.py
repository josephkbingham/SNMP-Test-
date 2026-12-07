#!/usr/bin/env python3
"""Find the iSite PRO SNMP module on the local network, then save the test settings.

  python3 discover.py --save monitor_settings.json      (what run.sh setup calls)
  python3 discover.py                                   (just list what it finds)

How it looks:
  1. SNMP GET (upsIdentAgentSoftwareVersion, upsIdentModel, sysName) to every address on this machine's
     subnet(s), with each likely community.  A UPS that answers is identified with its community.
  2. Web page: any address whose HTTP/HTTPS page has the title "iSite PRO".  This finds the module even
     when its SNMP community is locked to another manager address and so ignores this machine.
If several are found you pick one; if none is found, or you prefer, you type the IP address yourself.
Standard library only.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from isr_snmp_function_test import build_msg, parse_msg  # noqa: E402

UPS_OIDS = ["1.3.6.1.2.1.33.1.1.4.0", "1.3.6.1.2.1.33.1.1.2.0", "1.3.6.1.2.1.1.5.0"]
COMMUNITIES = ["test3", "test2", "test1", "public", "private"]
BENCH_DEFAULT = "192.168.8.123"
MAX_HOSTS = 1022                    # a /22 at most; bigger networks scan the /24 around this machine


def local_networks():
    """[(ifname, own_ip, IPv4Network)] for this machine's IPv4 networks (Linux 'ip'; else default route /24)."""
    nets = []
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"], capture_output=True,
                             text=True, timeout=5).stdout
        for line in out.splitlines():
            m = re.search(r"^\d+:\s+(\S+)\s+inet\s+([\d.]+)/(\d+)", line)
            if m:
                nets.append((m.group(1), m.group(2), ipaddress.ip_network("%s/%s" % (m.group(2), m.group(3)), False)))
    except (OSError, subprocess.SubprocessError):
        pass
    if not nets:
        me = source_ip("8.8.8.8")    # no packet is sent: this only asks the OS which address it would use
        if me:
            nets.append(("default", me, ipaddress.ip_network(me + "/24", False)))
    out = []
    for ifn, me, net in nets:
        if net.num_addresses - 2 > MAX_HOSTS:
            net = ipaddress.ip_network(me + "/24", False)
        out.append((ifn, me, net))
    return out


def source_ip(host):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, 161))
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def snmp_sweep(targets, communities, port=161, wait=2.0, rounds=2):
    """GET to every target with every community; returns {ip: dict(community, agent, model, name, ups)}."""
    found = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 0))
    sock.setblocking(False)
    nc = len(communities)
    binds = [(o, None) for o in UPS_OIDS]

    def drain(until):
        while time.time() < until:
            try:
                data, (ip, _) = sock.recvfrom(65535)
            except (BlockingIOError, InterruptedError):
                time.sleep(0.01)
                continue
            except OSError:                    # Windows: ICMP port unreachable from a previous send
                continue
            try:
                d = parse_msg(data)
            except Exception:
                continue
            comm = communities[d.get("rid", 0) % nc] if d.get("rid", -1) >= 0 else d.get("community")
            vals = {o: v for o, _, v in d.get("vbs", [])}
            ups = d.get("es") == 0 and vals.get(UPS_OIDS[0]) not in (None, "")
            if ip not in found or (ups and not found[ip]["ups"]):
                found[ip] = dict(community=d.get("community", comm), ups=ups, agent=vals.get(UPS_OIDS[0], ""),
                                 model=vals.get(UPS_OIDS[1], ""), name=vals.get(UPS_OIDS[2], ""))

    for _ in range(rounds):
        for ti, ip in enumerate(targets):
            if ip in found and found[ip]["ups"]:
                continue
            for ci, comm in enumerate(communities):
                try:
                    sock.sendto(build_msg(0, comm, 0xA0, ti * nc + ci, 0, 0, binds), (ip, port))
                except OSError:
                    pass
            if ti % 32 == 31:
                drain(time.time() + 0.02)      # pace the sends so a small router does not drop them
        drain(time.time() + wait)
    sock.close()
    return found


def http_title(ip, port, tls, timeout=0.8):
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return None
    try:
        s = raw
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            s = ctx.wrap_socket(raw, server_hostname=ip)
        s.settimeout(timeout * 2)
        s.sendall(("GET / HTTP/1.0\r\nHost: %s\r\n\r\n" % ip).encode())
        buf = b""
        while len(buf) < 16384:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        txt = buf.decode("latin1", "replace")
        m = re.search(r"<title>([^<]*)</title>", txt, re.I)
        if m:
            return m.group(1).strip()
        if re.search(r"^HTTP/\S+ 30[1278]", txt) and "https://" in txt.lower():
            return "->https"
        return ""
    except (OSError, ssl.SSLError):
        return None
    finally:
        try:
            raw.close()
        except OSError:
            pass


def web_sweep(targets, http_port=80, https_port=443):
    """{ip: title} for targets whose web page title says iSite (HTTP and HTTPS probed in parallel)."""
    jobs = [(ip, http_port, False) for ip in targets]
    if https_port:
        jobs += [(ip, https_port, True) for ip in targets]
    hits = {}
    with cf.ThreadPoolExecutor(256) as ex:
        for (ip, _, _), t in zip(jobs, ex.map(lambda j: http_title(j[0], j[1], j[2], 0.6), jobs)):
            if t and "isite" in t.lower():
                hits[ip] = t
    return hits


def ask(prompt, default=""):
    try:
        a = input("%s%s: " % (prompt, " [%s]" % default if default else "")).strip()
    except EOFError:
        a = ""
    return a or default


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--save", help="settings file to write (monitor_settings.json)")
    ap.add_argument("--communities", help="comma list to try (default: saved one, then %s)" % ",".join(COMMUNITIES))
    ap.add_argument("--extra", help="comma list of extra addresses to try (outside this subnet)")
    ap.add_argument("--no-scan", action="store_true", help="only try the saved / extra / bench-default addresses")
    ap.add_argument("--port", type=int, default=161, help=argparse.SUPPRESS)
    ap.add_argument("--http-port", type=int, default=80, help=argparse.SUPPRESS)
    ap.add_argument("--https-port", type=int, default=443, help=argparse.SUPPRESS)
    a = ap.parse_args()

    old = {}
    if a.save and Path(a.save).exists():
        try:
            old = json.loads(Path(a.save).read_text())
        except Exception:
            old = {}
    comms = [c for c in ([old.get("community")] + (a.communities.split(",") if a.communities else COMMUNITIES)) if c]
    comms = list(dict.fromkeys(comms))

    nets = local_networks()
    own = {me for _, me, _ in nets}
    targets = []
    if not a.no_scan:
        for _, me, net in nets:
            targets += [str(h) for h in net.hosts() if str(h) != me]
    extras = [x.strip() for x in (a.extra or "").split(",") if x.strip()] + [old.get("host") or "", BENCH_DEFAULT]
    targets = list(dict.fromkeys([t for t in extras if t] + targets))
    targets = [t for t in targets if t not in own or a.no_scan]

    print("\n=== Looking for the SNMP module")
    for ifn, me, net in nets:
        print("  this machine: %s on %s (%s)" % (me, net, ifn))
    if not nets:
        print("  this machine: no network address found - is the cable in / Wi-Fi up?")
    print("  trying %d addresses, communities %s ..." % (len(targets), ", ".join(comms)), flush=True)
    t0 = time.time()
    snmp = snmp_sweep(targets, comms, a.port)
    ups = {ip: d for ip, d in snmp.items() if d["ups"]}
    web = web_sweep([t for t in targets if t not in ups], a.http_port, a.https_port)
    print("  done in %.0f s" % (time.time() - t0))

    cands = []
    for ip, d in ups.items():
        cands.append((ip, d["community"], "SNMP OK: %s, agent %s, community '%s'%s" % (
            d["model"] or "UPS", d["agent"], d["community"], (", name " + d["name"]) if d["name"] else "")))
    for ip in web:
        cands.append((ip, "", "web page 'iSite PRO', but SNMP does not answer this machine"))
    others = [ip for ip, d in snmp.items() if not d["ups"]]
    if others:
        print("  (other SNMP devices, not a UPS: %s)" % ", ".join(others[:8]))

    host, comm = "", ""
    if cands:
        print()
        for i, (ip, _, why) in enumerate(cands, 1):
            print("  %d  %-15s %s" % (i, ip, why))
        print("  or type an IP address yourself")
        while True:
            pick = ask("\nUse which one (number, or an IP address)", "1")
            if pick.isdigit() and 1 <= int(pick) <= len(cands):
                host, comm = cands[int(pick) - 1][:2]
                break
            if pick.isdigit():
                print("  pick 1-%d, or type an IP address" % len(cands))
                continue
            host = pick
            break
    else:
        print("\n  No module found on this network.")
        print("  Check: module and this machine on the same router; module IP on its display / web page /")
        print("  the router's DHCP client list.  The bench default was %s." % BENCH_DEFAULT)
        host = ask("\nType the module IP address", old.get("host", ""))
    if not host:
        print("No address - nothing saved.")
        return 1
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            host = socket.gethostbyname(host)
        except OSError:
            print("'%s' is not an IP address or a known name - nothing saved." % host)
            return 1

    me = source_ip(host)
    if host in web and host not in ups:
        print("\n  %s is the module, but its SNMP ignores this machine (%s). On the module web page set the" % (host, me))
        print("  SNMP community's manager / source address to %s (or give this machine, via a router DHCP" % me)
        print("  reservation, the address the module already allows - the bench PC was 192.168.8.154).")
    comm = ask("Read-write community", comm or old.get("community") or comms[0])
    ro = ask("Read-only community (blank = none)", old.get("ro_community", ""))
    if comm and host not in ups:                 # confirm with the chosen community
        d = snmp_sweep([host], [comm], a.port, wait=1.5).get(host)
        print("  SNMP check: %s" % ("OK, agent " + d["agent"] if d and d["ups"] else
                                     "no answer yet (fix the module's community / manager address, then run the test)"))
    if a.save:
        Path(a.save).write_text(json.dumps({"host": host, "community": comm, "ro_community": ro, "bind": me,
                                            "trap_bind": "0.0.0.0", "trap_port": 162, "port": 161}, indent=1))
        print("Saved: module %s, community '%s', this machine %s -> %s" % (host, comm, me, a.save))
        print("For trap tests set the module's trap receiver to %s, port 162." % me)
    return 0


if __name__ == "__main__":
    sys.exit(main())

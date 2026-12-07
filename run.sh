#!/bin/sh
# ISR301 SNMP test (iSite PRO agent 1.10.28062) - plug and play launcher for a Raspberry Pi / Linux box.
#
#   sh run.sh            menu (finds the module on the network the first time and remembers it)
#   sh run.sh 1          guided bench test in a web page (every trap and control, one at a time + report)
#   sh run.sh 2          quick read-only check in this terminal (safe, changes nothing)
#   sh run.sh 3          practice: guided bench test against a simulated UPS (no hardware)
#   sh run.sh 4          offline self-test of the scripts
#   sh run.sh setup      find the module again / change address or community
#   sh run.sh 1 --new    extra options go to the program (here: start a new session)
#
# Needs only python3 (standard library). Settings: monitor_settings.json next to this file (not in git).
set -e
cd "$(dirname "$0")"
CFG=monitor_settings.json
WEB_PORT=8080

say() { printf '%s\n' "$*"; }

if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,7) else 1)'; then
    say "Python 3.7+ not found - installing python3 ..."
    sudo apt-get update && sudo apt-get install -y python3
fi

getcfg() { python3 -c "import json; print(json.load(open('$CFG')).get('$1') or '')" 2>/dev/null || true; }
src_ip_for() { ip -4 route get "$1" 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1; }
setup() {   # SNMP sweep + "iSite PRO" web page search; you type the IP if it is not found
    python3 discover.py --save "$CFG" || { [ -f "$CFG" ] || { say "No settings saved - run: sh run.sh setup"; exit 1; }; }
}
can_bind_162() { [ "$(id -u)" = "0" ] || python3 -c 'import socket; s=socket.socket(2,2); s.bind(("",162))' 2>/dev/null; }
fix_owner() { [ "$(id -u)" != "0" ] && for d in "$@"; do [ -d "$d" ] && sudo chown -R "$(id -u):$(id -g)" "$d" 2>/dev/null; done; true; }

MODE=${1:-}
[ -n "$MODE" ] && shift || true
if [ "$MODE" = "setup" ] || { [ ! -f "$CFG" ] && [ "$MODE" != "3" ] && [ "$MODE" != "4" ]; }; then
    setup
    [ "$MODE" = "setup" ] && MODE=""
fi
HOST=$(getcfg host); COMM=$(getcfg community)
ME=""
[ -n "$HOST" ] && ME=$(src_ip_for "$HOST")
if [ -f "$CFG" ] && [ -n "$ME" ] && [ "$ME" != "$(getcfg bind)" ]; then      # Pi moved network: refresh source IP
    python3 -c "import json; p='$CFG'; d=json.load(open(p)); d['bind']='$ME'; json.dump(d, open(p,'w'), indent=1)"
fi

if [ -z "$MODE" ]; then
    say ""
    say "ISR301 SNMP test    module ${HOST:-?}   community '${COMM:-?}'   this Pi ${ME:-?}"
    say ""
    say "  1  Guided bench test (web page)      every trap and control one at a time, report at the end"
    say "  2  Quick read-only check (terminal)  safe, changes nothing"
    say "  3  Practice run (simulated UPS)      learn the steps, no hardware"
    say "  4  Offline self-test"
    say "  5  Find the module again / change address or community"
    say ""
    printf 'Choose 1-5: '; read -r MODE
fi

case "$MODE" in
    1|3)
        DEMO=""; [ "$MODE" = "3" ] && DEMO="--demo"
        if [ -z "$DEMO" ]; then
            say ""
            say "Before you start, on the module web page:"
            say "  * SNMP community '$COMM' manager / source address = ${ME:-<this Pi IP>}"
            say "  * Trap receiver = ${ME:-<this Pi IP>}, port 162"
            say "  * Stop trap_monitor.py if it runs (it also uses UDP 162)."
        fi
        IP=${ME:-$(hostname -I 2>/dev/null | awk '{print $1}')}
        say ""
        say "Open in a browser:  http://localhost:$WEB_PORT   (on the Pi)   or   http://${IP:-<Pi IP>}:$WEB_PORT   (from the PC)"
        say "Stop with Ctrl+C. The session is saved all the time; start again to continue it."
        say ""
        if [ -z "$DEMO" ] && ! can_bind_162; then
            say "(the trap receiver needs UDP 162 - running with sudo)"
            set +e; sudo python3 bench_app.py --web-port "$WEB_PORT" "$@"; rc=$?; set -e
            fix_owner bench_sessions
        else
            set +e; python3 bench_app.py $DEMO --web-port "$WEB_PORT" "$@"; rc=$?; set -e
        fi
        exit $rc ;;
    2)
        set +e; python3 isr_snmp_function_test.py "$@"; rc=$?; set -e
        last=$(ls -1dt function_test_logs/run_* 2>/dev/null | head -n1)
        [ -n "$last" ] && say "" && say "Report: $(pwd)/$last/report.md"
        exit $rc ;;
    4)
        python3 isr_snmp_function_test.py --selftest | tail -3 ;;
    5)
        setup; exec sh "$(basename "$0")" ;;
    *)
        say "Unknown choice '$MODE'"; exit 2 ;;
esac

# ISR301 SNMP test (iSite PRO agent 1.10.28062)

Tests every SNMP trap and control function of the ISR301's iSite PRO module **one at a time**, from a
Raspberry Pi on the same router as the module, and builds a report of what works and what does not.
Python 3.7+ standard library only: nothing to install.

## Start

```bash
git clone https://github.com/josephkbingham/SNMP-Test-.git snmp-test     # first time
cd snmp-test
sh run.sh
```
Later: `cd snmp-test && git pull && sh run.sh`.

**First run: finding the module.** `run.sh` searches the Pi's network for the module. It sends SNMP queries
to every address and looks for the module's web page ("iSite PRO"). If it finds the module you just confirm
it. If not, you type the IP (from the module's web page, its display, or the router's list of DHCP clients).
The address, community and the Pi's own IP are saved in `monitor_settings.json`, which is not in git, so
`git pull` keeps them. `sh run.sh setup` searches again.

The module only answers SNMP from the manager address set for the community. If the search says
*"web page 'iSite PRO', but SNMP does not answer this machine"*, set that address to the Pi's IP on the
module web page. The search prints that IP.

## Menu

| | | |
|---|---|---|
| 1 | **Guided bench test** in a web page | every trap and control one at a time; report at the end |
| 2 | Quick read-only check in the terminal | all 119 OIDs, tree walks, access rules; changes nothing |
| 3 | Practice run against a simulated UPS | learn the steps without hardware |
| 4 | Offline self-test | checks the scripts |
| 5 | Find the module again | |

## The guided bench test (choice 1)

Open the address it prints, `http://localhost:8080` on the Pi or `http://<Pi IP>:8080` from the PC.

* **Left:** the test plan, with a result for each step. **Middle:** the current step: what it tests, what
  to do, and what is expected. **Right:** a live graph of output and input voltage, then the events and traps.
* **Every command that can switch the output asks you to confirm first.** The confirm box shows the exact
  OID and value, and a tick box for "dummy load only". Each command is sent once and never repeated
  automatically.
* **Polling:** the module is polled every second for the whole session, and pinged every 2 s. With no
  battery, the module loses power with the UPS. A missed poll is recorded. Three misses in a row mark the
  module as **lost**. When it answers again it is marked **back**, and a restarted sysUpTime marks a module
  **reboot**. Output OFF and ON are worked out from the output voltage.
* **After each command or action** you answer what you saw (output off? came back? whole UPS dark?). The
  report shows your answers next to what SNMP saw.
* **Retries:** a step can be run again. Every attempt is kept, and the last one gives the result. You can
  also mark a step N/A (e.g. battery tests with no battery fitted) or set its result yourself with a reason.
* **Restore / safety** buttons are always there: cancel a pending shutdown, output on (RFC or vendor MIB),
  auto-restart on. If SNMP cannot turn the output on, switch AC off and on.
* **Build report** opens the report: summary table, traps received, an **OID coverage table** (all 119 objects,
  each with its read result and, for the 23 read-write ones, the write test or control step that covers it),
  and for every step its commands, replies, timings, graph, timeline and your answers. **Download data** gives everything as a zip.

The session is saved after every event in `bench_sessions/<date_time>/`: `session.json`, `poll.csv`
(1 row per second), `events.jsonl`, `traps.csv`, `report.html`, `results.csv`. If the app or the Pi stops,
start it again and the same session continues. `sh run.sh 1 --new` starts a new session.

Order of the steps:

| Section | Steps |
|---|---|
| Set-up | S-1 connection and unit details, S-2 read-only conformance (all 119 OIDs), S-3 writable objects (set, read back, restore) |
| Traps | T-3 nsNotifyRestart (save SNMP settings), T-1 coldStart (reboot the module from its web page) |
| Controls, no output change | C-1 shutdown type, C-8 / C-7 auto-restart, C-9 / C-10 battery test, C-4 out-of-range value |
| Controls that switch the output | C-2 shutdown after 30 s, C-5 start-up after 10 s, C-3 cancel a shutdown, C-6 reboot, C-11 / C-13 / C-12 vendor (PPC) off / on / reboot |
| Power | P-1 AC loss and return (no battery: outage and recovery; with battery: on-battery traps), T-4 battery traps |

## Notes

* The trap receiver needs UDP 162, so `run.sh` uses sudo for choice 1. Stop `trap_monitor.py` first if it
  is running.
* Anyone who can reach port 8080 can use the page and send commands, so use it on the bench network only.
  `sh run.sh 1 --web-bind 127.0.0.1` limits it to the Pi's own browser.

## Files

| File | |
|---|---|
| `run.sh` | launcher |
| `bench_app.py`, `bench_ui.html` | guided bench test (web page, poller, trap receiver, report) |
| `discover.py` | finds the module on the network |
| `isr_snmp_function_test.py` | read-only / scripted test (`--help` for options) |
| `isitepro_oid_catalog.py` | the supported OIDs, controls and traps of agent 1.10.28062 |
| `isr_snmp_psd.py` | SNMP encoding helpers |

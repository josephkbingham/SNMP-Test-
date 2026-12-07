"""iSite PRO 1.10.28062 SNMP catalog: every OID and trap the agent implements.

Single source of truth for
  spec_builder\\build_supported_oids_spec.py   (the Word spec)
  snmp_psd_test\\isr_snmp_function_test.py      (the bench test)

How it was derived (2026-12-06): Questions\\Connectivity-release-ip_snmp-28062.tar.gz is the
build OUTPUT (flash images, git 1cefc8c2), not source.  The iSite PRO rootfs (squashfs, xz) holds
one statically linked, stripped ARM FDPIC binary, /opt/ametek/bin/isitepro, which embeds Net-SNMP
and four MIB modules (ORfc1628Mib, OMegatecPpcMib, OEnvmonMib, OSnmpdMib).  The Net-SNMP
'struct variable' registration tables (magic, ASN type, RO/RW, sub-OID) were read from .data, the
OID -> internal property names from the findVar/write_method code, and the traps from the
sendTrap() virtual of each MIB module.  'fw' = from the binary; 'bench' = seen on the unit
(2026-11-16..25 logs, agent 1.10.28059/28060).  Run this file to dump JSON + CSV.

Stdlib only.
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

FW_VERSION = "1.10.28062"
FW_GIT = "1cefc8c25360888934c614bb9514e36b0151212c"
BENCH_FW = "1.10.28059 / 1.10.28060"

RFC = "1.3.6.1.2.1.33.1"           # upsObjects
PPC = "1.3.6.1.4.1.935.1.1.1"      # PPC (Megatec) ups subtree
WELL_KNOWN = "1.3.6.1.2.1.33.1.6.3"
TEST_IDS = "1.3.6.1.2.1.33.1.7.7"

# ---------------------------------------------------------------- objects
# fields: oid (instance), name, group, mib, type, access (as registered in fw),
#         prop (internal property the handler reads/writes), units, values,
#         bench (status from the 11-16..11-25 logs), note, check (test hint)
O = []


def obj(oid, name, group, mib, typ, access, prop="", units="", values="", bench="", note="", check=None):
    O.append(dict(oid=oid, name=name, group=group, mib=mib, type=typ, access=access, prop=prop,
                  units=units, values=values, bench=bench, note=note, check=check or {}))


# --- MIB-II system / snmp groups (Net-SNMP built-in)
S = "1.3.6.1.2.1.1."
obj(S + "1.0", "sysDescr", "System", "MIB-II", "OCTET STRING", "RO", "", "", "Linux kernel string", "PASS")
obj(S + "2.0", "sysObjectID", "System", "MIB-II", "OBJECT IDENTIFIER", "RO", "", "",
    "1.3.6.1.4.1.8072.3.2.10 (Net-SNMP generic Linux)", "PASS",
    "Net-SNMP default, not an AMETEK OID.", {"equals": "1.3.6.1.4.1.8072.3.2.10"})
obj(S + "3.0", "sysUpTime", "System", "MIB-II", "TimeTicks", "RO", "", "0.01 s", "", "PASS")
obj(S + "4.0", "sysContact", "System", "MIB-II", "OCTET STRING", "RW", "", "", "", "PASS (read only)",
    "Written by the agent config from the web page; SNMP SET may be overwritten at the next config reload.", {"rw": "text"})
obj(S + "5.0", "sysName", "System", "MIB-II", "OCTET STRING", "RW", "", "", "isitepro-<serial>", "PASS (read only)", "", {"rw": "text"})
obj(S + "6.0", "sysLocation", "System", "MIB-II", "OCTET STRING", "RW", "", "", "", "PASS (read only)", "", {"rw": "text"})
obj("1.3.6.1.2.1.11.29.0", "snmpOutTraps", "SNMP", "MIB-II", "Counter32", "RO", "", "count",
    "", "PASS", "Rises by one for every trap PDU sent (per sink).", {})
obj("1.3.6.1.2.1.11.30.0", "snmpEnableAuthenTraps", "SNMP", "MIB-II", "INTEGER", "RO*", "", "",
    "1 enabled / 2 disabled", "PASS (reads 2)",
    "The app never writes 'authtrapenable', so authenticationFailure traps stay disabled; Net-SNMP refuses a SET "
    "('ignoring attempted override of read-only snmpEnableAuthenTraps.0').", {"equals": 2})

# --- RFC 1628 UPS-MIB scalars  (ORfc1628Mib, base 1.3.6.1.2.1.33.1)
g = "Ident"
obj(RFC + ".1.1.0", "upsIdentManufacturer", g, "RFC1628", "OCTET STRING", "RO", "Manufacturer", "", "e.g. AMETEK INTELLIPOWER", "PASS")
obj(RFC + ".1.2.0", "upsIdentModel", g, "RFC1628", "OCTET STRING", "RO", "Model", "", "e.g. FA11000", "PASS")
obj(RFC + ".1.3.0", "upsIdentUPSSoftwareVersion", g, "RFC1628", "OCTET STRING", "RO", "UPSFirmwareVersion", "", "e.g. RevE", "PASS")
obj(RFC + ".1.4.0", "upsIdentAgentSoftwareVersion", g, "RFC1628", "OCTET STRING", "RO", "(agent build string)", "",
    "1.10.28062 on this build", "PASS", "", {"equals_fw": True})
obj(RFC + ".1.5.0", "upsIdentName", g, "RFC1628", "OCTET STRING", "RW", "IdentName", "", "", "PASS (read only)", "", {"rw": "text"})
obj(RFC + ".1.6.0", "upsIdentAttachedDevices", g, "RFC1628", "OCTET STRING", "RW", "AttachedDevices", "", "", "PASS (read only)",
    "Serves '?' on the bench unit.", {"rw": "text"})
g = "Battery"
obj(RFC + ".2.1.0", "upsBatteryStatus", g, "RFC1628", "INTEGER", "RO", "BatteryStatus", "",
    "1 unknown / 2 normal / 3 low / 4 depleted", "PASS", "", {"range": [1, 4]})
obj(RFC + ".2.2.0", "upsSecondsOnBattery", g, "RFC1628", "INTEGER", "RO", "SecondsOnBattery", "s", "0 when on AC", "PASS", "", {"range": [0, 100000]})
obj(RFC + ".2.3.0", "upsEstimatedMinutesRemaining", g, "RFC1628", "INTEGER", "RO", "EstimatedMinutesRemaining", "min", "", "PASS", "", {"range": [0, 100000]})
obj(RFC + ".2.4.0", "upsEstimatedChargeRemaining", g, "RFC1628", "INTEGER", "RO", "EstimatedChargeRemaining", "%", "0..100", "PASS", "", {"range": [0, 100]})
obj(RFC + ".2.5.0", "upsBatteryVoltage", g, "RFC1628", "INTEGER", "RO", "BatteryVoltage", "0.1 V DC", "", "PASS", "", {"range": [0, 5000]})
obj(RFC + ".2.6.0", "upsBatteryCurrent", g, "RFC1628", "INTEGER", "RO", "BatteryCurrent", "0.1 A DC", "", "PASS", "", {"range": [-5000, 5000]})
obj(RFC + ".2.7.0", "upsBatteryTemperature", g, "RFC1628", "INTEGER", "RO", "BatteryTemperature", "deg C", "", "PASS", "", {"range": [-40, 100]})
g = "Input"
obj(RFC + ".3.1.0", "upsInputLineBads", g, "RFC1628", "Counter32", "RO", "InputLineBads", "count", "", "DEFECT",
    "Stays 0 through real outages (module does not count them).", {})
obj(RFC + ".3.2.0", "upsInputNumLines", g, "RFC1628", "INTEGER", "RO", "NumInputLines", "", "1", "PASS", "", {"range": [0, 3]})
obj(RFC + ".3.3.1.2.1", "upsInputFrequency.1", g, "RFC1628", "INTEGER", "RO", "InputFrequency", "0.1 Hz", "", "PASS", "", {"range": [0, 700]})
obj(RFC + ".3.3.1.3.1", "upsInputVoltage.1", g, "RFC1628", "INTEGER", "RO", "InputVoltage", "V RMS", "", "PASS", "", {"range": [0, 300]})
obj(RFC + ".3.3.1.4.1", "upsInputCurrent.1", g, "RFC1628", "INTEGER", "RO", "InputCurrent", "0.1 A RMS", "", "DEFECT",
    "Not measured by the ISR301; served as 0.", {})
obj(RFC + ".3.3.1.5.1", "upsInputTruePower.1", g, "RFC1628", "INTEGER", "RO", "InputTruePower", "W", "", "DEFECT",
    "Not measured by the ISR301; served as 0.", {})
g = "Output"
obj(RFC + ".4.1.0", "upsOutputSource", g, "RFC1628", "INTEGER", "RO", "OutputSource", "",
    "1 other / 2 none / 3 normal / 4 bypass / 5 battery / 6 booster / 7 reducer", "DEFECT",
    "Output-off is served as 1 (other) instead of 2 (none).", {"range": [1, 7]})
obj(RFC + ".4.2.0", "upsOutputFrequency", g, "RFC1628", "INTEGER", "RO", "OutputFrequency", "0.1 Hz", "", "PASS", "", {"range": [0, 700]})
obj(RFC + ".4.3.0", "upsOutputNumLines", g, "RFC1628", "INTEGER", "RO", "NumOutputLines", "", "1", "PASS", "", {"range": [0, 3]})
obj(RFC + ".4.4.1.2.1", "upsOutputVoltage.1", g, "RFC1628", "INTEGER", "RO", "OutputVoltage", "V RMS", "", "PASS", "", {"range": [0, 300]})
obj(RFC + ".4.4.1.3.1", "upsOutputCurrent.1", g, "RFC1628", "INTEGER", "RO", "OutputCurrent", "0.1 A RMS", "", "DEFECT",
    "Wrong scale: served in A, not 0.1 A (0.8 A reads 0).", {})
obj(RFC + ".4.4.1.4.1", "upsOutputPower.1", g, "RFC1628", "INTEGER", "RO", "OutputTruePower", "W", "", "PASS", "", {"range": [0, 20000]})
obj(RFC + ".4.4.1.5.1", "upsOutputPercentLoad.1", g, "RFC1628", "INTEGER", "RO", "OutputPercentLoad", "%", "", "PASS", "", {"range": [0, 200]})
g = "Bypass"
obj(RFC + ".5.1.0", "upsBypassFrequency", g, "RFC1628", "INTEGER", "RO", "BypassFrequency", "0.1 Hz", "0 (no bypass reading)", "PASS", "", {})
obj(RFC + ".5.2.0", "upsBypassNumLines", g, "RFC1628", "INTEGER", "RO", "NumBypassLines", "", "0 -> table has no rows", "PASS", "", {"range": [0, 3]})
g = "Alarm"
obj(RFC + ".6.1.0", "upsAlarmsPresent", g, "RFC1628", "Gauge32", "RO", "(alarm table size)", "count", "", "DEFECT",
    "Reads 1 on a healthy unit (permanent BatteryBad).", {"range": [0, 40]})
g = "Test"
obj(RFC + ".7.1.0", "upsTestId", g, "RFC1628", "OBJECT IDENTIFIER", "RW", "TestId", "",
    "33.1.7.7.1 none / .2 abort / .3 general / .4 quick battery / .5 deep calibration", "PASS (read only)",
    "SET starts a test (see controls). Reads 33.1.7.7.1.", {})
obj(RFC + ".7.2.0", "upsTestSpinLock", g, "RFC1628", "INTEGER", "RW", "(spin lock)", "", "", "PASS (read only)",
    "RFC 1628: a SET with the current value succeeds and increments it; a stale value is refused (test W-SL).",
    {"rw": "spinlock"})
obj(RFC + ".7.3.0", "upsTestResultsSummary", g, "RFC1628", "INTEGER", "RO", "TestResults", "",
    "1 donePass / 2 doneWarning / 3 doneError / 4 aborted / 5 inProgress / 6 noTestsInitiated", "PASS", "", {"range": [1, 6]})
obj(RFC + ".7.4.0", "upsTestResultsDetail", g, "RFC1628", "OCTET STRING", "RO", "TestResults", "", "", "PASS")
obj(RFC + ".7.5.0", "upsTestStartTime", g, "RFC1628", "TimeTicks", "RO", "TestStartTime", "sysUpTime", "", "PASS")
obj(RFC + ".7.6.0", "upsTestElapsedTime", g, "RFC1628", "TimeTicks", "RO", "TestElapsedTime", "0.01 s", "", "PASS")
g = "Control"
obj(RFC + ".8.1.0", "upsShutdownType", g, "RFC1628", "INTEGER", "RW", "ControlShutdownType", "", "1 output / 2 system", "GAP",
    "SET noError but nothing reaches the UPS; reads 0.", {})
obj(RFC + ".8.2.0", "upsShutdownAfterDelay", g, "RFC1628", "INTEGER", "RW", "ControlShutdownAfterDelay", "s",
    "1..999 start, -1 cancel", "GAP", "SET noError but no PSD frame within 96 s; reads 0.", {})
obj(RFC + ".8.3.0", "upsStartupAfterDelay", g, "RFC1628", "INTEGER", "RW", "ControlStartUpAfterDelay (write) / "
    "'ControlStartupAfterDelay' (read - misspelt)", "s", "1..30000 start, -1 cancel", "GAP",
    "SET returns badValue, nothing sent. The GET path asks for 'ControlStartupAfterDelay' (lower-case u) which no "
    "UPS driver defines.", {})
obj(RFC + ".8.4.0", "upsRebootWithDuration", g, "RFC1628", "INTEGER", "RW", "ControlRebootWithDuration", "s",
    "1..300 (DSP accepts 1..30000), -1 cancel", "PARTIAL",
    "Reaches the UPS (^S005RWD10, ack ^1) but SNMP replies badValue after 0.5-0.9 s.", {})
obj(RFC + ".8.5.0", "upsAutoRestart", g, "RFC1628", "INTEGER", "RW", "ControlAutoRestart", "", "1 on / 2 off", "NOT TESTED", "", {})
g = "Config"
for sub, nm, prop, unit, acc, rng in (
        (1, "upsConfigInputVoltage", "ConfigInputVoltage", "V RMS", "RW", [0, 300]),
        (2, "upsConfigInputFreq", "ConfigInputFrequency", "0.1 Hz (as served)", "RW", [0, 700]),
        (3, "upsConfigOutputVoltage", "ConfigOutputVoltage", "V RMS", "RW", [0, 300]),
        (4, "upsConfigOutputFreq", "ConfigOutputFrequency", "0.1 Hz (as served)", "RW", [0, 700]),
        (5, "upsConfigOutputVA", "ConfigOutputVA", "VA", "RO", [0, 100000]),
        (6, "upsConfigOutputPower", "ConfigOutputPower", "W", "RO", [0, 100000]),
        (7, "upsConfigLowBattTime", "ConfigLowBatteryTime", "min", "RW", [0, 600]),
        (8, "upsConfigAudibleStatus", "ConfigAudibleStatus", "", "RW", [1, 3]),
        (9, "upsConfigLowVoltageTransferPoint", "ConfigLowVoltageTransferPoint", "V RMS", "RW", [0, 300]),
        (10, "upsConfigHighVoltageTransferPoint", "ConfigHighVoltageTransferPoint", "V RMS", "RW", [0, 300])):
    obj(RFC + ".9.%d.0" % sub, nm, g, "RFC1628", "INTEGER", acc, prop, unit,
        "1 disabled / 2 enabled / 3 muted" if sub == 8 else "", "PASS (read only)" if acc == "RW" else "PASS",
        "Registered read-write; the ISR301 (IP UPS driver) has no SYS.* config path, so a SET is expected to fail or be ignored."
        if acc == "RW" else "", {"range": rng, "rw": "same-value" if acc == "RW" else None})

# --- RFC 1628 tables registered but empty on the ISR301 / index columns
obj(RFC + ".5.3.1.2.1", "upsBypassVoltage.1", "Bypass", "RFC1628", "INTEGER", "RO", "BypassVoltage", "V RMS",
    "no row (upsBypassNumLines = 0)", "PASS (not supported)", "Columns 2-4 registered; noSuchName while NumLines = 0.", {"absent_ok": True})
obj(RFC + ".6.2.1.1.1", "upsAlarmId.1", "Alarm", "RFC1628", "INTEGER", "RO", "(alarm table)", "", "row exists only while an alarm is present",
    "PASS", "", {"absent_ok": True})
obj(RFC + ".6.2.1.2.1", "upsAlarmDescr.1", "Alarm", "RFC1628", "OBJECT IDENTIFIER", "RO", "(alarm table)", "",
    "1.3.6.1.2.1.33.1.6.3.<n>", "PASS", "", {"absent_ok": True, "prefix": WELL_KNOWN})
obj(RFC + ".6.2.1.3.1", "upsAlarmTime.1", "Alarm", "RFC1628", "TimeTicks", "RO", "(alarm table)", "sysUpTime", "", "PASS", "", {"absent_ok": True})

# --- PPC (Megatec) enterprise MIB, 1.3.6.1.4.1.935.1.1.1  (OMegatecPpcMib)
P = []


def ppc(sub, name, prop, typ="INTEGER", access="RO", units="", values="", note=""):
    obj(PPC + sub + ".0", name, "PPC " + sub.split(".")[1], "PPC-935", typ, access, prop, units, values,
        "PASS (walk)" if access == "RO" else "NOT TESTED", note, {"ppc": True})


ppc(".1.1.1", "upsBaseIdentModel", "Model", "OCTET STRING")
ppc(".1.1.2", "upsBaseIdentUpsName", "IdentName", "OCTET STRING")
ppc(".1.2.1", "upsSmartIdentFirmwareRevision", "UPSFirmwareVersion", "OCTET STRING")
ppc(".1.2.2", "upsSmartIdentDateOfManufacture", "ManufactureDate", "OCTET STRING")
ppc(".1.2.3", "upsSmartIdentUpsSerialNumber", "SerialNumber", "OCTET STRING")
ppc(".1.2.4", "upsSmartIdentAgentFirmwareRevision", "(agent build string)", "OCTET STRING", values="1.10.28062")
ppc(".2.1.1", "upsBaseBatteryStatus", "BatteryStatus")
ppc(".2.1.2", "upsBaseBatteryTimeOnBattery", "SecondsOnBattery", units="s")
ppc(".2.1.3", "upsBaseBatteryLastReplaceDate", "ConfigBattReplaceDate", "OCTET STRING")
ppc(".2.2.1", "upsSmartBatteryCapacity", "EstimatedChargeRemaining", units="%")
ppc(".2.2.2", "upsSmartBatteryVoltage", "BatteryVoltage")
ppc(".2.2.3", "upsSmartBatteryTemperature", "Temperature")
ppc(".2.2.4", "upsSmartBatteryRunTimeRemaining", "EstimatedMinutesRemaining")
ppc(".2.2.5", "upsSmartBatteryReplaceIndicator", "BatteryReplacementIndicator", values="1 no / 2 replace")
ppc(".2.2.6", "upsSmartBatteryFullChargeVoltage", "(constant 0)")
ppc(".2.2.7", "upsSmartBatteryCurrent", "BatteryCurrent")
ppc(".3.1.1", "upsBaseInputPhase", "(constant 1)")
ppc(".3.2.1", "upsSmartInputLineVoltage", "InputVoltage")
ppc(".3.2.2", "upsSmartInputMaxLineVoltage", "InputMaxVolts")
ppc(".3.2.3", "upsSmartInputMinLineVoltage", "InputMinVolts")
ppc(".3.2.4", "upsSmartInputFrequency", "InputFrequency")
ppc(".3.2.5", "upsSmartInputLineFailCause", "(constant 0)")
ppc(".4.1.1", "upsBaseOutputStatus", "OutputSource (mapped)", values="1 unknown / 2 onLine / 3 onBattery / 4 onBoost / "
    "6 onBypass / 8 standBy (off) / 9 onBuck")
ppc(".4.2.1", "upsSmartOutputVoltage", "OutputVoltage x 10", units="0.1 V")
ppc(".4.2.3", "upsSmartOutputLoad", "OutputPercentLoad", units="%", note=".4.2.2 (output frequency) is not registered.")
ppc(".5.1.1", "upsBaseConfigNumDevices", "(constant 0)")
ppc(".5.2.1", "upsSmartConfigRatedOutputVoltage", "ConfigOutputVoltage x 10", units="0.1 V")
ppc(".5.2.2", "upsSmartConfigHighTransferVolt", "ConfigHighVoltageTransferPoint x 10", units="0.1 V")
ppc(".5.2.3", "upsSmartConfigLowTransferVolt", "ConfigLowVoltageTransferPoint x 10", units="0.1 V")
for s_, n_ in ((".5.2.4", "upsSmartConfigAlarm"), (".5.2.7", "upsSmartConfigSensitivity")):
    ppc(s_, n_, "(constant 1)")
for s_, n_ in ((".5.2.5", "upsSmartConfigAlarmTimer"), (".5.2.6", "upsSmartConfigMinReturnCapacity"),
               (".5.2.9", "upsSmartConfigReturnDelay"), (".5.2.10", "upsSmartConfigShutdownDelay"),
               (".5.2.11", "upsSmartConfigUpsSleepTime"), (".5.2.12", "upsSmartConfigSetEEPROMDefaults")):
    ppc(s_, n_, "(constant 0)")
ppc(".5.2.8", "upsSmartConfigLowBatteryRunTime", "ConfigLowBatteryTime x 60", units="s")
ppc(".6.1.1", "upsBaseControlConserveBattery", "(constant 1)")
ppc(".6.2.1", "upsSmartControlUpsOff", "SET 2 -> ControlShutdownAfterDelay = 1", access="RW",
    values="reads 1; write 2 = turn off", note="Any other value is ignored. Always answers noError (result not checked).")
ppc(".6.2.2", "upsSmartControlRebootUps", "SET 2 -> ControlRebootWithDuration = 5", access="RW",
    values="reads 1; write 2 = reboot (5 s off)", note="Always answers noError.")
for s_, n_ in ((".6.2.3", "upsSmartControlUpsSleep"), (".6.2.4", "upsSmartControlDummyBatteryTest"),
               (".6.2.5", "upsSmartControlRunTimeCalibration")):
    ppc(s_, n_, "(constant 1)")
ppc(".6.2.6", "upsSmartControlUpsOn", "SET 2 -> ControlStartUpAfterDelay = 1", access="RW",
    values="reads 1; write 2 = turn on", note="Always answers noError.")
for s_ in (".7.2.1", ".7.2.2", ".7.2.3", ".7.2.5", ".7.2.6", ".7.2.7"):
    ppc(s_, "upsSmartTest" + s_, "(constant 1)")
for s_ in (".7.2.4", ".7.2.8"):
    ppc(s_, "upsSmartTest" + s_, "(constant empty string)", "OCTET STRING")

# --- Environment-monitor MIBs (OEnvmonMib).  Two roots; tables empty with no CAM-ESM probe.
for root, tag in (("1.3.6.1.4.1.574.10", "ONEAC-style"), ("1.3.6.1.4.1.1364.10", "Chloride-style")):
    obj(root + ".1.0", "envmon sensor count (%s)" % tag, "EnvMon", "ENVMON", "INTEGER", "RO", "", "", "0 with no probe", "PASS (walk)", "", {})
    obj(root + ".3.1.0", "envmon alarms present (%s)" % tag, "EnvMon", "ENVMON", "INTEGER", "RO", "", "", "0", "PASS (walk)", "", {})

# ---------------------------------------------------------------- SNMP control functions
# expected serial frame on the module -> UPS link (P4 RS-232), from the module's OUpsIp::control()
# and FW00509F.  'flag' = OUpsIp control bit.
CONTROLS = [
    dict(id="C-1", oid=RFC + ".8.1.0", name="upsShutdownType", value=1, prop="ControlShutdownType", flag="0x01",
         frame="^S004SDA1", dsp="^1, but SDA is a TODO stub in FW00509F (no action)", safety="none",
         bench="noError, nothing sent (GAP)", expect="SNMP noError, frame ^S004SDA1 on the wire, read-back 1"),
    dict(id="C-2", oid=RFC + ".8.2.0", name="upsShutdownAfterDelay", value=30, prop="ControlShutdownAfterDelay", flag="0x02",
         frame="^S005PSD30", dsp="^1; output off after 30 s (on battery escalates to full shutdown)", safety="OUTPUT OFF",
         bench="noError in 9-108 ms, nothing sent within 96 s (GAP)",
         expect="SNMP noError, ^S005PSD30, read-back counts down, output off at 30 s"),
    dict(id="C-3", oid=RFC + ".8.2.0", name="upsShutdownAfterDelay (cancel)", value=-1, prop="ControlShutdownAfterDelay", flag="0x02",
         frame="^S005PSD-1", dsp="^1, pending shutdown cancelled", safety="none",
         bench="noError, nothing sent (GAP)", expect="SNMP noError, ^S005PSD-1, output stays on"),
    dict(id="C-4", oid=RFC + ".8.2.0", name="upsShutdownAfterDelay (out of range)", value=1000, prop="ControlShutdownAfterDelay",
         flag="0x02", frame="^S007PSD1000 (module does not range-check)", dsp="^0 (rejected)", safety="none expected",
         bench="noError (GAP: RFC 1628 expects badValue)", expect="SNMP badValue / wrongValue and nothing sent"),
    dict(id="C-5", oid=RFC + ".8.3.0", name="upsStartupAfterDelay", value=10, prop="ControlStartUpAfterDelay", flag="0x04",
         frame="^S005STD10", dsp="^1; output on after 10 s", safety="OUTPUT ON",
         bench="badValue, nothing sent (GAP)", expect="SNMP noError, ^S005STD10"),
    dict(id="C-6", oid=RFC + ".8.4.0", name="upsRebootWithDuration", value=10, prop="ControlRebootWithDuration", flag="0x08",
         frame="^S005RWD10", dsp="^1; inverter off now, back on after 10 s (load on bypass while off)", safety="OUTPUT INTERRUPT",
         bench="frame sent, DSP ^1, unit rebooted, SNMP badValue after 0.5-0.9 s (PARTIAL)",
         expect="SNMP noError, ^S005RWD10, output source leaves 3 and returns"),
    dict(id="C-7", oid=RFC + ".8.5.0", name="upsAutoRestart on", value=1, prop="ControlAutoRestart", flag="0x10",
         frame="^S004ATR1", dsp="^1, saved to flash", safety="none", bench="not tested", expect="SNMP noError, ^S004ATR1, reads 1"),
    dict(id="C-8", oid=RFC + ".8.5.0", name="upsAutoRestart off", value=2, prop="ControlAutoRestart", flag="0x10",
         frame="^S004ATR0", dsp="^1, saved to flash", safety="none", bench="not tested", expect="SNMP noError, ^S004ATR0, reads 2"),
    dict(id="C-9", oid=RFC + ".7.1.0", name="upsTestId = quick battery test", value=("oid", TEST_IDS + ".4"), prop="TestId",
         flag="test 0x08", frame="^S004TST2", dsp="no reply: TST is a TODO stub in FW00509F", safety="none",
         bench="not tested", expect="SNMP noError, ^S004TST2; upsTestResultsSummary 5 then 1..4"),
    dict(id="C-10", oid=RFC + ".7.1.0", name="upsTestId = abort", value=("oid", TEST_IDS + ".2"), prop="TestId",
         flag="test 0x02", frame="^S005TST-1", dsp="no reply (stub)", safety="none", bench="not tested",
         expect="SNMP noError, ^S005TST-1"),
    dict(id="C-11", oid=PPC + ".6.2.1.0", name="PPC upsSmartControlUpsOff = 2", value=2, prop="ControlShutdownAfterDelay = 1",
         flag="0x02", frame="^S004PSD1", dsp="^1; output off after 1 s", safety="OUTPUT OFF",
         bench="not tested", expect="SNMP noError, ^S004PSD1 (same internal path as C-2)"),
    dict(id="C-12", oid=PPC + ".6.2.2.0", name="PPC upsSmartControlRebootUps = 2", value=2, prop="ControlRebootWithDuration = 5",
         flag="0x08", frame="^S004RWD5", dsp="^1; off now, on after 5 s", safety="OUTPUT INTERRUPT",
         bench="not tested", expect="SNMP noError, ^S004RWD5 (same internal path as C-6)"),
    dict(id="C-13", oid=PPC + ".6.2.6.0", name="PPC upsSmartControlUpsOn = 2", value=2, prop="ControlStartUpAfterDelay = 1",
         flag="0x04", frame="^S004STD1", dsp="^1; output on after 1 s", safety="OUTPUT ON",
         bench="not tested", expect="SNMP noError, ^S004STD1"),
]

# ---------------------------------------------------------------- traps (all SNMPv1: snmpd.conf has only 'trapsink')
NS_ENT = "1.3.6.1.4.1.8072.4"          # Net-SNMP objid_enterprisetrap (NETSNMP_NOTIFICATION_MIB)
SYSOID = "1.3.6.1.4.1.8072.3.2.10"
TRAPS = [
    dict(id="T-1", name="coldStart", source="Net-SNMP", enterprise=SYSOID, generic=0, specific=0, varbinds=[],
         when="snmpd thread starts (module boot, or agent restart)", rfc_form="generic 0", bench="not verified"),
    dict(id="T-2", name="nsNotifyShutdown", source="Net-SNMP", enterprise=NS_ENT, generic=6, specific=2, varbinds=[],
         when="snmpd thread stops", rfc_form="NET-SNMP-AGENT-MIB nsNotifyShutdown", bench="not verified",
         note="Same enterprise/specific as T-5 (upsTrapTestCompleted); tell them apart by the varbinds."),
    dict(id="T-3", name="nsNotifyRestart", source="Net-SNMP", enterprise=NS_ENT, generic=6, specific=3, varbinds=[],
         when="snmpd re-reads its config (e.g. SNMP settings saved on the web page)", rfc_form="NET-SNMP-AGENT-MIB nsNotifyRestart",
         bench="not verified", note="Same enterprise/specific as T-6 (upsTrapAlarmEntryAdded); tell them apart by the varbinds."),
    dict(id="T-4", name="upsTrapOnBattery", source="ORfc1628Mib", enterprise=NS_ENT, generic=6, specific=1,
         varbinds=[RFC + ".2.3.0 upsEstimatedMinutesRemaining", RFC + ".2.2.0 upsSecondsOnBattery",
                   RFC + ".9.7.0 upsConfigLowBattTime"],
         when="internal alarm bit 1 (OnBattery) sets; sent once per transition (no 1-minute repeat)",
         rfc_form="RFC 1628: enterprise 1.3.6.1.2.1.33.2, specific 1", bench="not verified",
         note="Replaces upsTrapAlarmEntryAdded for the OnBattery alarm (the row is still added)."),
    dict(id="T-5", name="upsTrapTestCompleted", source="ORfc1628Mib", enterprise=NS_ENT, generic=6, specific=2,
         varbinds=[RFC + ".7.1.0 upsTestId", RFC + ".7.2.0 upsTestSpinLock", RFC + ".7.3.0 upsTestResultsSummary",
                   RFC + ".7.4.0 upsTestResultsDetail", RFC + ".7.5.0 upsTestStartTime", RFC + ".7.6.0 upsTestElapsedTime"],
         when="internal alarm bit 23 (TestInProgress) clears", rfc_form="RFC 1628: enterprise 1.3.6.1.2.1.33.2, specific 2",
         bench="not verified", note="Cannot occur on the ISR301 today: the DSP's TST is a stub."),
    dict(id="T-6", name="upsTrapAlarmEntryAdded", source="ORfc1628Mib", enterprise=NS_ENT, generic=6, specific=3,
         varbinds=[RFC + ".6.2.1.1.<id> upsAlarmId", RFC + ".6.2.1.2.<id> upsAlarmDescr (= 33.1.6.3.<n>)"],
         when="any mapped alarm bit sets, except OnBattery (T-4)", rfc_form="RFC 1628: enterprise 1.3.6.1.2.1.33.2, specific 3",
         bench="not verified"),
    dict(id="T-7", name="upsTrapAlarmEntryRemoved", source="ORfc1628Mib", enterprise=NS_ENT, generic=6, specific=4,
         varbinds=[RFC + ".6.2.1.1.<id> upsAlarmId", RFC + ".6.2.1.2.<id> upsAlarmDescr (= 33.1.6.3.<n>)"],
         when="any mapped alarm bit clears, except TestInProgress (T-5); includes OnBattery clearing",
         rfc_form="RFC 1628: enterprise 1.3.6.1.2.1.33.2, specific 4", bench="not verified"),
    dict(id="T-8", name="envmon alarm on", source="OEnvmonMib", enterprise="1.3.6.1.4.1.1364.10.4.1", generic=6, specific=3,
         varbinds=["1.3.6.1.4.1.1364.10.2.... (sensor, alarm no, CAN address)"],
         when="CAM-ESM environment probe alarm sets", rfc_form="vendor", bench="n/a (no probe fitted)"),
    dict(id="T-9", name="envmon alarm off", source="OEnvmonMib", enterprise="1.3.6.1.4.1.1364.10.4.2", generic=6, specific=4,
         varbinds=["1.3.6.1.4.1.1364.10.2.... (sensor, alarm no, CAN address)"],
         when="CAM-ESM environment probe alarm clears", rfc_form="vendor", bench="n/a (no probe fitted)"),
]
NOT_SENT = [
    ("warmStart (generic 1)", "Net-SNMP never sends it in this build."),
    ("authenticationFailure (generic 4)", "snmpEnableAuthenTraps = 2 and the app never writes authtrapenable."),
    ("PPC / Megatec traps (enterprise 1.3.6.1.4.1.935)", "OMegatecPpcMib::sendTrap() is an empty function (bx lr)."),
    ("SNMPv2c / v3 notifications, INFORMs", "the generated snmpd.conf has only 'trapsink' (v1) lines."),
    ("'Auth', 'Trigger', manual-control events", "the web settings sendAuthTraps / sendTriggerTraps / sendManualControlTraps "
     "gate these events, but no MIB module turns them into a trap PDU."),
]

# RFC 1628 well-known alarms: internal alarm bit (n-1) <-> upsAlarm n.  Names 25.. are the module's
# own extra alarms; they map to undefined 33.1.6.3.25+ OIDs if a driver ever sets them.
ALARMS = [
    (1, "upsAlarmBatteryBad", "ReplaceBattery", "DEFECT: always present on the bench unit"),
    (2, "upsAlarmOnBattery", "OnBattery", "PASS (trap is T-4)"),
    (3, "upsAlarmLowBattery", "LowBattery", "PASS (emulated)"),
    (4, "upsAlarmDepletedBattery", "DepletedBattery", "PASS (emulated)"),
    (5, "upsAlarmTempBad", "OverTemperature", "PASS (emulated)"),
    (6, "upsAlarmInputBad", "InputOutOfTolerance", "GAP: not raised in real outages"),
    (7, "upsAlarmOutputBad", "OutputBad", "NOT TESTED"),
    (8, "upsAlarmOutputOverload", "OutputOverload", "PASS (emulated)"),
    (9, "upsAlarmOnBypass", "OnBypass", "never raised"),
    (10, "upsAlarmBypassBad", "BypassBad", "never raised"),
    (11, "upsAlarmOutputOffAsRequested", "OutputOffAsRequested", "DEFECT: raised for any output-off"),
    (12, "upsAlarmUpsOffAsRequested", "UpsOffAsRequested", "NOT TESTED"),
    (13, "upsAlarmChargerFailed", "ChargerFailed", "NOT TESTED"),
    (14, "upsAlarmUpsOutputOff", "UpsOutputOff", "GAP: not raised"),
    (15, "upsAlarmUpsSystemOff", "UpsSystemOff", "NOT TESTED"),
    (16, "upsAlarmFanFailure", "FanFailure", "GAP: not raised"),
    (17, "upsAlarmFuseFailure", "FuseFailure", "NOT TESTED"),
    (18, "upsAlarmGeneralFault", "GeneralFault", "GAP: not raised"),
    (19, "upsAlarmDiagnosticTestFailed", "DiagnosticsTestFailed", "never raised"),
    (20, "upsAlarmCommunicationsLost", "LostComm", "NOT TESTED"),
    (21, "upsAlarmAwaitingPower", "AwaitingPower", "GAP"),
    (22, "upsAlarmShutdownPending", "ShutdownPending", "GAP (PSD never sent)"),
    (23, "upsAlarmShutdownImminent", "ShutdownImminent", "GAP: not raised"),
    (24, "upsAlarmTestInProgress", "DiagnosticsTestInProgress", "never raised"),
    (25, "(undefined in RFC 1628)", "AutonomyCalibration", "would serve 33.1.6.3.25"),
    (26, "(undefined in RFC 1628)", "GeneralWarning", "would serve 33.1.6.3.26"),
    (27, "(undefined in RFC 1628)", "BatteryCharging", "would serve 33.1.6.3.27"),
    (28, "(undefined in RFC 1628)", "BackfeedRelayFailure", "would serve 33.1.6.3.28"),
    (29, "(undefined in RFC 1628)", "BatteryFuseBlown", "would serve 33.1.6.3.29"),
    (30, "(undefined in RFC 1628)", "SystemRestartPending", "would serve 33.1.6.3.30"),
    (31, "(undefined in RFC 1628)", "BatteryDegraded", "would serve 33.1.6.3.31"),
]
ALARM_NAME = {n: nm for n, nm, _, _ in ALARMS}

# Other trees the agent serves (Net-SNMP built-ins) - listed, not tested individually.
OTHER_TREES = [
    ("1.3.6.1.2.1.1.8 / 1.9", "sysORLastChange, sysORTable", "Net-SNMP"),
    ("1.3.6.1.2.1.11", "snmp group counters (snmpInPkts ... snmpProxyDrops)", "Net-SNMP"),
    ("1.3.6.1.6.3.10.2.1", "snmpEngine (engineID, boots, time, max msg size)", "SNMP-FRAMEWORK-MIB"),
    ("1.3.6.1.6.3.11.2.1", "snmpMPDStats", "SNMP-MPD-MIB"),
    ("1.3.6.1.6.3.15.1.1 / 1.2", "usmStats, usmUserTable", "SNMP-USER-BASED-SM-MIB"),
    ("1.3.6.1.6.3.16.1", "vacmContextTable, vacmSecurityToGroupTable, vacmAccessTable, vacmViewTreeFamilyTable",
     "SNMP-VIEW-BASED-ACM-MIB"),
]


def by_oid():
    return {o["oid"]: o for o in O}


def dump(folder: Path):
    folder = Path(folder)
    data = dict(fw=FW_VERSION, git=FW_GIT, objects=O, controls=CONTROLS, traps=TRAPS, not_sent=NOT_SENT,
                alarms=ALARMS, other_trees=OTHER_TREES)
    (folder / "isitepro_28062_oids.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
    with open(folder / "isitepro_28062_oids.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["oid", "name", "group", "mib", "type", "access", "internal property", "units", "values", "bench", "note"])
        for o in O:
            w.writerow([o[k] for k in ("oid", "name", "group", "mib", "type", "access", "prop", "units", "values", "bench", "note")])
    return len(O), len(CONTROLS), len(TRAPS)


if __name__ == "__main__":
    n = dump(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent)
    print("objects %d, controls %d, traps %d" % n)

import base64
from datetime import datetime, timedelta, timezone

import pytest

from eventscope import detections as d
from eventscope import report, timeline, ui
from eventscope.demo import demo_events
from eventscope.parser import Event, NotAnEvtxFile, parse_evtx

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def ev(seconds, event_id, channel="Security", **data):
    return Event(T0 + timedelta(seconds=seconds), event_id, channel, "Test", "PC1", seconds, data)


def fail(sec, user="bob", ip="10.0.0.9", code="0xc000006a"):
    return ev(sec, 4625, TargetUserName=user, IpAddress=ip, LogonType="3", SubStatus=code)


def ok(sec, user="bob", ip="10.0.0.9", kind="3"):
    return ev(sec, 4624, TargetUserName=user, IpAddress=ip, LogonType=kind)


def rules(events):
    return {f.rule for f in d.run_all(events)}


def one(events, name):
    found = [f for f in d.run_all(events) if f.rule == name]
    assert len(found) == 1
    return found[0]


def test_demo_finds_the_full_attack():
    findings = d.run_all(demo_events())
    assert {f.rule for f in findings} == {
        "brute_force", "success_after_failures", "suspicious_process",
        "admin_group_add", "service_installed", "log_cleared", "discovery_burst"}
    assert d.verdict(findings)[0] == "Likely malicious"


def test_brute_force_threshold():
    assert "brute_force" not in rules([fail(i) for i in range(9)])
    assert "brute_force" in rules([fail(i) for i in range(10)])


def test_slow_failures_are_not_brute_force():
    assert "brute_force" not in rules([fail(i * 300) for i in range(20)])


def test_spray_and_username_guessing_are_told_apart():
    spray = one([fail(i, f"user{i}") for i in range(8)], "password_spray")
    guess = one([fail(i, f"user{i}", code="0xc0000064") for i in range(8)], "password_spray")
    assert (spray.severity, guess.severity) == ("High", "Medium")
    assert "do not exist" in guess.title


def test_success_after_failures():
    remote = one([fail(i) for i in range(6)] + [ok(10)], "success_after_failures")
    console = one([fail(i) for i in range(6)] + [ok(10, kind="2")], "success_after_failures")
    assert (remote.severity, console.severity) == ("Critical", "Medium")


def test_success_from_another_ip_or_before_failures_is_ignored():
    assert "success_after_failures" not in rules([fail(i) for i in range(6)] + [ok(10, ip="10.0.0.1")])
    assert "success_after_failures" not in rules([ok(0)] + [fail(i) for i in range(1, 7)])


def test_success_during_spray():
    events = [fail(i, f"user{i}") for i in range(8)] + [ok(20, "user3")]
    assert one(events, "success_after_failures").user == "user3"


def test_spray_hit_on_first_try():
    spray = [fail(i, f"user{i}") for i in range(8)]
    assert one(spray + [ok(20, "priya")], "success_after_failures").severity == "High"
    # Already seen from this source before the attack, e.g. behind a shared proxy
    earlier = Event(T0 - timedelta(hours=2), 4624, "Security", "Test", "PC1", 0, ok(0, "priya").data)
    assert "success_after_failures" not in rules([earlier] + spray + [ok(20, "priya")])


def test_hidden_script_is_flagged():
    text = "&(" + "+".join(f"'{c}'" for c in "invoke-somethingodd") + ")"
    assert "suspicious_script" in rules(
        [ev(0, 4104, "Microsoft-Windows-PowerShell/Operational", ScriptBlockText=text)])


def test_rdp_only_flagged_from_public_ip():
    assert "external_rdp" in rules([ok(0, ip="8.8.8.8", kind="10")])
    assert "external_rdp" not in rules([ok(0, ip="192.168.1.5", kind="10")])


def test_normal_group_change_is_ignored():
    assert not rules([ev(0, 4732, TargetUserName="Printer Users", TargetSid="S-1-5-32-550")])


@pytest.mark.parametrize("flag", ["-e", "-ec", "-enc", "-EncodedCommand", "/enc"])
def test_encoded_powershell_is_decoded(flag):
    blob = base64.b64encode("Get-Process".encode("utf-16-le")).decode()
    assert d.decode_powershell(f"powershell.exe -nop {flag} {blob}") == "Get-Process"


def test_execution_policy_is_not_mistaken_for_encoding():
    assert d.decode_powershell("powershell -ExecutionPolicy RemoteSignedButLonger -File a.ps1") is None


def test_split_script_blocks_are_joined():
    parts = [ev(i, 4104, "Microsoft-Windows-PowerShell/Operational", ScriptBlockId="x",
                MessageNumber=str(i + 1), ScriptBlockText=t)
             for i, t in enumerate(["$c.Down", "loadString('x')"])]
    assert "suspicious_script" in rules(parts)


def test_normal_processes_are_quiet():
    for command in ("notepad.exe a.txt", "powershell.exe -File C:\\Scripts\\backup.ps1",
                    "net user", "vssadmin list shadows", "certutil -hashfile a.exe SHA256"):
        assert not rules([ev(0, 4688, CommandLine=command, NewProcessName="C:\\x.exe")]), command


def test_report_escapes_attacker_text():
    events = [ev(0, 1102, SubjectUserName="<script>alert(1)</script>")]
    findings = d.run_all(events)
    html = report.html_report(d.verdict(findings), findings, timeline.build(findings),
                              d.coverage(events), ["a"], 1, str, "UTC")
    assert "<script>" not in html
    assert report._safe_cell("=1+1") == "'=1+1"


def test_timeline_folds_repeats():
    rows = timeline.build(d.run_all([fail(i) for i in range(30)]))
    assert len(rows) == 1 and rows[0]["count"] == 30


def test_wrong_file_type():
    with pytest.raises(NotAnEvtxFile):
        parse_evtx(b"hello")


def test_risk_score_matches_verdict_band():
    assert ui.risk_score([]) == 0
    assert ui.risk_score(d.run_all(demo_events())) == 100
    assert 50 <= ui.risk_score(d.run_all([ev(0, 1102, SubjectUserName="a")])) < 80


def test_cards_escape_attacker_text():
    f = d.run_all([ev(0, 1102, SubjectUserName="<img src=x onerror=alert(1)>")])[0]
    assert "<img" not in ui.finding_card(f, "2026-01-01 00:00:00", "2026-01-01 00:00:00")


def test_every_mapping_exists_in_attack():
    from eventscope import attack
    from eventscope.detections_advanced import MAPPED, REGISTRY_PATTERNS
    for technique, tactic in MAPPED.items():
        assert tactic in attack.TECHNIQUES[technique][1], technique
    for p in d.COMMAND_PATTERNS + d.PARENT_PATTERNS + REGISTRY_PATTERNS:
        assert attack.name(p[-3]) == p[-2] and p[-1] in attack.TECHNIQUES[p[-3]][1], p[-3]


def test_kerberoasting_needs_different_services():
    def ticket(i, service, kind="0x17"):
        return ev(i, 4769, TargetUserName="bob", ServiceName=service, TicketEncryptionType=kind, Status="0x0")
    assert "kerberoasting" in rules([ticket(i, f"svc{i}") for i in range(5)])
    assert not rules([ticket(i, "svc") for i in range(9)])
    assert not rules([ticket(i, f"svc{i}", "0x12") for i in range(9)])


def test_dcsync_ignores_domain_controllers():
    props = "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"
    assert "dcsync" in rules([ev(0, 4662, SubjectUserName="bob", Properties=props)])
    assert not rules([ev(0, 4662, SubjectUserName="DC01$", Properties=props)])


def test_normal_sysmon_activity_is_quiet():
    log = "Microsoft-Windows-Sysmon/Operational"
    assert not rules([
        ev(0, 13, log, TargetObject=r"HKU\S-1\Software\Microsoft\Windows\CurrentVersion\Run\OneDrive",
           Details=r"C:\Users\bob\AppData\Local\Microsoft\OneDrive\OneDrive.exe"),
        ev(1, 13, log, TargetObject=r"HKLM\x\Winlogon\Shell", Details="explorer.exe"),
        ev(2, 10, log, SourceImage=r"C:\Windows\System32\svchost.exe", GrantedAccess="0x1410",
           TargetImage=r"C:\Windows\System32\lsass.exe"),
        ev(3, 10, log, SourceImage=r"C:\x.exe", GrantedAccess="0x1000", TargetImage=r"C:\Windows\System32\lsass.exe")])


@pytest.mark.parametrize("technique, parent, image, command", [
    ("T1546.008", r"C:\Windows\System32\utilman.exe", r"C:\Windows\System32\cmd.exe", "cmd.exe"),
    ("T1685", "", "", "powershell Set-MpPreference -DisableRealtimeMonitoring $true"),
    ("T1686.003", "", "", "netsh advfirewall set allprofiles state off"),
    ("T1218.001", "", "", "hh.exe http://example.test/a.chm"),
    ("T1685.001", "", "", "auditpol /clear /y"),
    ("T1547.001", "", "", r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v a /d b.exe"),
])
def test_process_patterns(technique, parent, image, command):
    found = d.run_all([ev(0, 4688, ParentProcessName=parent, NewProcessName=image, CommandLine=command)])
    assert [f.technique for f in found] == [technique]


def test_asrep_roasting():
    data = dict(TargetUserName="bob", Status="0x0", TicketEncryptionType="0x17", IpAddress="10.0.0.9")
    assert "asrep_roasting" in rules([ev(0, 4768, PreAuthType="0", **data)])
    assert not rules([ev(0, 4768, PreAuthType="2", **data)])

import pytest

from eventscope import allowlist, detections as d, notes, proctree, report, sessions
from eventscope.demo import demo_events
from tests.test_eventscope import ev, fail, ok

FINDINGS = d.run_all(demo_events())


def test_session_follows_the_attacker():
    events = demo_events()
    found = sessions.build(events, d.run_all(events))
    s = found[0]
    assert (s.user, s.logon_id, s.admin, s.source, s.severity) == ("admin", 0x5A1F3, True, "10.0.0.55", "Critical")
    assert {4688, 4720, 4732, 1102} <= {e.event_id for e in s.actions}
    normal = next(s for s in found if s.user == "priya")
    assert normal.logoff and not normal.findings


def test_reused_logon_id_makes_a_new_session():
    a, b = ok(0), ok(100, "amy")
    a.data["TargetLogonId"] = b.data["TargetLogonId"] = "0x99"
    assert len(sessions.build([a, b], [])) == 2


def test_system_session_is_ignored():
    assert not sessions.build([ev(0, 4688, SubjectLogonId="0x3e7")], [])


def test_process_tree_links_and_marks():
    events = demo_events()
    roots = proctree.build(events, d.run_all(events))
    ps = next(n for n in proctree.walk(roots) if n.name == "powershell.exe")
    assert [c.name for c in ps.children] == ["whoami.exe", "hostname.exe", "ipconfig.exe"]
    assert ps.parent.name == "cmd.exe" and ps.severity == "High"
    shown = proctree.mark(roots)
    names = {n.name for r in shown for n in proctree.walk([r]) if n.show}
    assert "cmd.exe" in names and "notepad.exe" not in names


def test_reused_pid_is_not_linked_to_the_wrong_parent():
    events = [ev(0, 4688, NewProcessId="0x10", ProcessId="0x1", NewProcessName=r"C:\a.exe"),
              ev(1, 4688, NewProcessId="0x20", ProcessId="0x10", NewProcessName=r"C:\c.exe",
                 ParentProcessName=r"C:\b.exe")]
    child = next(n for n in proctree.walk(proctree.build(events, [])) if n.name == "c.exe")
    assert child.parent.name == "b.exe"


def test_very_deep_tree():
    events = [ev(i, 4688, NewProcessId=hex(i + 2), ProcessId=hex(i + 1), NewProcessName="x.exe") for i in range(3000)]
    roots = proctree.build(events, [])
    proctree.mark(roots, only_findings=False)
    assert sum(1 for _ in proctree.walk(roots)) == 3001


def entry(**values):
    return allowlist.validate({"reason": "CHG001 approved", **values})


def test_allowlist_matches_all_filled_boxes():
    f = next(f for f in FINDINGS if f.rule == "brute_force")
    assert allowlist.matches(entry(user="ADMIN", source="10.0.0.*"), f)
    assert not allowlist.matches(entry(user="admin", source="10.0.0.1"), f)
    assert not allowlist.matches(entry(user="adm"), f)
    assert not allowlist.matches(entry(user="admin", finding="Other"), f)


@pytest.mark.parametrize("bad", [{}, [], {"user": "bob"}, {"reason": "approved"}, {"user": "*", "reason": "approved"}])
def test_allowlist_needs_a_target_and_a_reason(bad):
    with pytest.raises(ValueError):
        allowlist.validate(bad)


def test_notes_reach_the_report_safely():
    n = notes.blank("ES-1")
    n.update(analyst="Khushal", conclusion="Confirmed incident", summary="<b>x</b>")
    n["findings"][notes.key_of(FINDINGS[0])] = {"decision": "True positive", "note": "=cmd"}
    hidden = [(FINDINGS[-1], entry(user="x"))]
    html = report.html_report(("Suspicious", ""), FINDINGS, [], [], [], 1, str, "UTC", n, hidden)
    assert "Confirmed incident" in html and "True positive" in html and "CHG001" in html and "<b>x</b>" not in html
    assert "'=cmd" in report.findings_csv(FINDINGS, str, n)


def test_notes_for_another_case_are_refused():
    with pytest.raises(ValueError):
        notes.validate(notes.blank("ES-1"), "ES-2")
    assert notes.validate(notes.blank("ES-1"), "ES-1") == notes.blank("ES-1")


# False positives found by running ordinary Windows logs
def admin_add(actor, member="S-1-5-21-1-1001"):
    return [ev(0, 4720, SubjectUserName=actor, TargetUserName="john", TargetSid="S-1-5-21-1-1001"),
            ev(1, 4732, SubjectUserName=actor, TargetUserName="Administrators", TargetSid="S-1-5-32-544", MemberSid=member)]


def test_windows_setup_is_not_critical():
    worst = lambda events: d.run_all(events)[0].severity
    assert worst(admin_add("WIN-ABC$")) == "Medium"
    assert worst(admin_add("bob")) == "Critical"
    assert worst(admin_add("bob", "S-1-5-21-9-512")[1:]) == "Low"


def test_computer_account_failures_are_low():
    assert d.run_all([fail(i, "PC7$") for i in range(20)])[0].severity == "Low"


def test_password_tool_in_a_task_is_critical():
    xml = "<Command>cmd</Command><Arguments>/c a.exe sekurlsa::logonpasswords &gt; o.txt</Arguments>"
    f = d.run_all([ev(0, 4698, TaskName="x", TaskContent=xml)])[0]
    assert f.severity == "Critical" and "> o.txt" in f.details[0]


def test_ordinary_services_are_grouped():
    events = [ev(i, 7045, "System", ServiceName=f"s{i}", ImagePath=r"C:\Windows\System32\a.exe") for i in range(9)]
    assert [f.severity for f in d.run_all(events)] == ["Low"]

"""A made-up attack for trying the app without a log file."""
import base64
from datetime import datetime, timedelta, timezone

from .parser import Event

HOST = "FIN-PC07"
ATTACKER = "10.0.0.55"


def demo_events():
    start = datetime(2026, 12, 22, 2, 14, tzinfo=timezone.utc)
    events = []

    def add(minute, second, event_id, channel="Security", **data):
        events.append(Event(start + timedelta(minutes=minute, seconds=second), event_id, channel,
                            "Demo", HOST, 1000 + len(events), data))

    system32 = "C:\\Windows\\System32\\"
    powershell = system32 + r"WindowsPowerShell\v1.0\powershell.exe"

    def process(minute, second, user, logon, pid, parent_pid, image, parent, command):
        add(minute, second, 4688, SubjectUserName=user, SubjectLogonId=logon, NewProcessId=pid,
            ProcessId=parent_pid, NewProcessName=image, ParentProcessName=parent, CommandLine=command)

    # Normal activity earlier in the night
    add(-50, 0, 4624, TargetUserName="priya", LogonType="2", IpAddress="127.0.0.1", TargetLogonId="0x21c40")
    process(-49, 0, "priya", "0x21c40", "0x8a4", "0x7f0", r"C:\Windows\explorer.exe",
            system32 + "userinit.exe", "explorer.exe")
    process(-48, 0, "priya", "0x21c40", "0x91c", "0x8a4", system32 + "notepad.exe",
            r"C:\Windows\explorer.exe", "notepad.exe notes.txt")
    add(-20, 0, 7045, "System", ServiceName="Printer Helper",
        ImagePath=r'"C:\Program Files\PrinterCo\helper.exe"', AccountName="LocalSystem")
    add(-10, 0, 4634, TargetUserName="priya", TargetLogonId="0x21c40", LogonType="2")

    for i in range(85):  # brute force
        add(0, i * 2, 4625, TargetUserName="admin", LogonType="3", IpAddress=ATTACKER,
            Status="0xc000006d", SubStatus="0xc000006a")
    session = "0x5a1f3"
    add(3, 5, 4624, TargetUserName="admin", LogonType="10", IpAddress=ATTACKER, TargetLogonId=session)
    add(3, 6, 4672, SubjectUserName="admin", SubjectLogonId=session)
    process(3, 20, "admin", session, "0xb10", "0xa98", r"C:\Windows\explorer.exe",
            system32 + "userinit.exe", "explorer.exe")
    process(4, 30, "admin", session, "0xc24", "0xb10", system32 + "cmd.exe",
            r"C:\Windows\explorer.exe", "cmd.exe")
    hidden = base64.b64encode("whoami; hostname; ipconfig /all".encode("utf-16-le")).decode()
    process(5, 0, "admin", session, "0xd38", "0xc24", powershell, system32 + "cmd.exe",
            f"powershell.exe -nop -w hidden -enc {hidden}")
    for i, (name, command) in enumerate([("whoami", "whoami"), ("hostname", "hostname"),
                                         ("ipconfig", "ipconfig /all")]):
        process(5, 2 + i, "admin", session, hex(0xE00 + i * 8), "0xd38", system32 + name + ".exe",
                powershell, command)
    add(7, 0, 4720, SubjectUserName="admin", SubjectLogonId=session, TargetUserName="support1",
        TargetSid="S-1-5-21-1-2-3-1009")
    add(7, 20, 4732, SubjectUserName="admin", SubjectLogonId=session, TargetUserName="Administrators",
        TargetSid="S-1-5-32-544", MemberSid="S-1-5-21-1-2-3-1009")
    add(9, 0, 7045, "System", ServiceName="WinUpdateSvc",
        ImagePath=r"C:\Users\Public\svc.exe", AccountName="LocalSystem")
    add(11, 0, 1102, SubjectUserName="admin", SubjectLogonId=session)
    return sorted(events, key=lambda e: e.time)

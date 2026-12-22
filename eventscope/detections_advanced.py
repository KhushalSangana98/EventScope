"""More detection rules: Active Directory attacks, registry changes, memory
access and discovery. Importing this file registers them with detections.py."""
import re
from datetime import timedelta

from .detections import (COMMAND_PATTERNS, COVERAGE, PARENT_PATTERNS, Finding, bursts, decode_powershell,
                         group, most_in_window, pick, processes, rule, short, unique)

TEN_MINUTES = timedelta(minutes=10)


# ---------- Active Directory ----------

@rule
def kerberoasting(events, s):
    tickets = [e for e in pick(events, "Security", 4769)
               if e.get("TicketEncryptionType").lower() in ("0x17", "0x18")
               and e.get("Status", default="0x0").lower() == "0x0"
               and not e.get("ServiceName").endswith("$") and e.get("ServiceName").lower() != "krbtgt"]
    for (host, _, source), items in group(
            tickets, lambda e: (e.computer, e.target.lower(), e.source)).items():
        for burst in bursts(items, TEN_MINUTES):
            services = unique(e.get("ServiceName") for e in burst)
            if most_in_window(burst, TEN_MINUTES, lambda e: e.get("ServiceName")) < 5:
                continue
            yield Finding(
                "kerberoasting", "Possible Kerberoasting", "High",
                "T1558.003", "Kerberoasting", "Credential Access", host,
                f"{burst[0].target} requested RC4 tickets for {len(services)} service accounts.",
                "Attackers collect service tickets and crack the passwords offline. RC4 tickets "
                "are the easiest to crack.",
                "Old applications that still need RC4, or a security scan.",
                ["Check whether this user normally uses these services.",
                 "Reset the service account passwords to long random ones.",
                 "Move the accounts to AES or managed service accounts."],
                burst, burst[0].target, source, ["Services: " + ", ".join(services[:40])])


@rule
def asrep_roasting(events, s):
    hits = [e for e in pick(events, "Security", 4768)
            if e.get("PreAuthType") == "0" and e.get("Status").lower() == "0x0"
            and e.get("TicketEncryptionType").lower() in ("0x17", "0x18")
            and not e.target.endswith("$")]
    for (host, source), items in group(hits, lambda e: (e.computer, e.source)).items():
        names = unique(e.target for e in items)
        yield Finding(
            "asrep_roasting", "Possible AS-REP roasting", "High",
            "T1558.004", "AS-REP Roasting", "Credential Access", host,
            f"{source or 'An unrecorded source'} got tickets without pre-authentication "
            f"for {len(names)} account(s).",
            "Without pre-authentication, anyone can request data that lets them crack the "
            "password offline.",
            "An old system that needs pre-authentication turned off.",
            ["Turn Kerberos pre-authentication back on for these accounts.",
             "Reset their passwords.", "Investigate the source machine."],
            items, names[0], source, ["Accounts: " + ", ".join(names[:40])])


REPLICATION_RIGHTS = re.compile(r"(?i)1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c")


@rule
def dcsync(events, s):
    hits = [e for e in pick(events, "Security", 4662)
            if REPLICATION_RIGHTS.search(e.get("Properties")) and e.subject and not e.subject.endswith("$")]
    for (host, user), items in group(hits, lambda e: (e.computer, e.subject)).items():
        yield Finding(
            "dcsync", "Possible DCSync attack", "Critical",
            "T1003.006", "DCSync", "Credential Access", host,
            f"{user} used directory replication rights, which can copy every domain password hash.",
            "Normally only domain controllers replicate the directory. A user account doing it "
            "suggests credential theft.",
            "The Microsoft Entra Connect sync account (often named MSOL_...) does this by design.",
            ["Check whether this is the approved sync account.",
             "If not, isolate the source and disable the account.",
             "Plan a domain-wide credential reset, including krbtgt twice."], items, user)


@rule
def account_abuse(events, s):
    for e in pick(events, "Security", 4765):
        yield Finding(
            "sid_history", "SID history added to an account", "High",
            "T1134.005", "SID-History Injection", "Privilege Escalation", e.computer,
            f"{e.subject} added SID history to {e.target}.",
            "SID history can secretly give an account the rights of another account or group.",
            "A planned domain migration.",
            ["Confirm a migration is under way.", "Check which SID was added and remove it if unapproved."],
            [e], e.target, details=[f"Added: {e.get('SourceUserName')} {e.get('SourceSid')}"])
    for e in pick(events, "Security", 4794):
        yield Finding(
            "dsrm_password", "Domain controller recovery password changed", "High",
            "T1098", "Account Manipulation", "Persistence", e.computer,
            f"{e.subject or 'Unknown user'} tried to set the DSRM administrator password.",
            "The DSRM account is a local admin on a domain controller and can be a hidden way back in.",
            "Planned domain controller maintenance.",
            ["Look for a change ticket.", "Confirm with the person who made the change."], [e], e.subject)


@rule
def pass_the_hash(events, s):
    hits = [e for e in pick(events, "Security", 4624)
            if e.get("LogonType") == "9" and e.get("LogonProcessName").strip().lower() == "seclogo"]
    for (host, user), items in group(hits, lambda e: (e.computer, e.target)).items():
        yield Finding(
            "pass_the_hash", "Possible pass-the-hash", "Medium",
            "T1550.002", "Pass the Hash", "Lateral Movement", host,
            f"{user} created {len(items)} type 9 logon(s) with new credentials.",
            "Tools that reuse stolen password hashes create this kind of logon.",
            "An administrator using runas /netonly, which looks identical.",
            ["Ask the user whether they used runas /netonly.",
             "Look for LSASS access just before this time.",
             "Check where the account connected next."], items, user)


REMOTE_EXEC_PIPE = re.compile(r"(?i)^(psexesv[c]|paexe[c]|remco[m]|csexe[c])|-(stdin|stdout|stderr)$")


@rule
def remote_exec_share(events, s):
    hits = [e for e in pick(events, "Security", 5145)
            if REMOTE_EXEC_PIPE.search(e.get("RelativeTargetName"))]
    for (host, user, source), items in group(hits, lambda e: (e.computer, e.subject, e.source)).items():
        yield Finding(
            "remote_exec_share", "PsExec-style remote access", "High",
            "T1021.002", "SMB/Windows Admin Shares", "Lateral Movement", host,
            f"{user} used remote execution files from {source or 'an unrecorded source'}.",
            "PsExec and similar tools let an attacker run commands on other machines.",
            "IT staff using PsExec for support.",
            ["Confirm with the user.", "Check which service was installed (7045) and what it ran.",
             "Investigate the source machine."], items, user, source,
            unique(e.get("RelativeTargetName") for e in items)[:10])


# ---------- Sysmon: registry, files, WMI and memory ----------

ZERO, ONE = r"0x0+\)|^0$", r"0x0*1\)|^1$"
RISKY_VALUE = r"powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|\bcmd(\.exe)?\W+/|\\temp\\|\\users\\public\\"
# (registry path, value, title, severity, technique, name, tactic)
REGISTRY_PATTERNS = [
    (r"\\currentversion\\(policies\\explorer\\)?run(once|services)?\\", RISKY_VALUE,
     "Suspicious program set to start with Windows", "High",
     "T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),
    (r"\\winlogon\\(shell|userinit)$", r"^(?!\s*(explorer\.exe|c:\\windows\\system32\\userinit\.exe,?)\s*$)",
     "Windows logon program changed", "High", "T1547.004", "Winlogon Helper DLL", "Persistence"),
    (r"\\image file execution options\\[^\\]+\\debugger$|\\silentprocessexit\\[^\\]+\\monitorprocess$", r".",
     "Program hijacked through a debugger setting", "High",
     "T1546.012", "Image File Execution Options Injection", "Persistence"),
    (r"(mscfile|ms-settings|exefile|folder)\\shell\\(open|runas)\\command", r".",
     "Registry change used for UAC bypass", "High",
     "T1548.002", "Bypass User Account Control", "Privilege Escalation"),
    (r"\\policies\\system\\(enablelua|consentpromptbehavioradmin)$", ZERO,
     "User Account Control weakened", "High", "T1112", "Modify Registry", "Defense Impairment"),
    (r"\\wdigest\\uselogoncredential$", ONE,
     "Windows set to keep passwords in memory", "High", "T1112", "Modify Registry", "Defense Impairment"),
    (r"\\windows defender\\.*disable\w+$", ONE,
     "Defender turned off in the registry", "High", "T1685", "Disable or Modify Tools", "Defense Impairment"),
    (r"\\scriptblocklogging\\enablescriptblocklogging$", ZERO, "PowerShell logging turned off", "High",
     "T1685.001", "Disable or Modify Windows Event Log", "Defense Impairment"),
    (r"\\terminal server\\fdenytsconnections$", ZERO,
     "Remote Desktop turned on", "Medium", "T1112", "Modify Registry", "Defense Impairment"),
]
REGISTRY_PATTERNS = [(re.compile("(?i)" + p[0]), re.compile("(?i)" + p[1])) + p[2:] for p in REGISTRY_PATTERNS]


@rule
def registry_change(events, s):
    hits = [(p[2:], e) for e in pick(events, "Sysmon", 13) for p in REGISTRY_PATTERNS
            if p[0].search(e.get("TargetObject")) and p[1].search(e.get("Details"))]
    grouped = {}
    for match, e in hits:
        grouped.setdefault((match, e.computer), []).append(e)
    for ((title, severity, tid, tname, tactic), host), items in grouped.items():
        yield Finding(
            "registry_change", title, severity, tid, tname, tactic, host,
            f"{len(items)} registry change(s) made by {items[0].get('Image', default='unknown program')}.",
            "Attackers change these settings to survive restarts, gain rights or weaken protection.",
            "Software installers and IT policy can change the same settings.",
            ["Check the program that made the change.", "Compare with a clean machine or your baseline.",
             "Undo the change if it is not approved."],
            items, items[0].get("User"),
            details=unique(short(f"{e.get('TargetObject')} = {e.get('Details')}", 400) for e in items)[:10])


@rule
def startup_file(events, s):
    hits = [e for e in pick(events, "Sysmon", 11)
            if re.search(r"(?i)\\start menu\\programs\\startup\\(?!desktop\.ini)", e.get("TargetFilename"))]
    for host, items in group(hits, lambda e: e.computer).items():
        yield Finding(
            "startup_file", "File placed in the Startup folder", "Medium",
            "T1547.001", "Registry Run Keys / Startup Folder", "Persistence", host,
            f"{len(items)} file(s) added by {items[0].get('Image')}.",
            "Files in this folder run every time the user logs on.",
            "Some normal programs add a shortcut here.",
            ["Check the file's signature and hash.", "Find which process created it."],
            items, details=unique(e.get("TargetFilename") for e in items)[:10])


@rule
def wmi_persistence(events, s):
    hits = [e for e in pick(events, "Sysmon", 20) if e.get("Operation").lower() == "created"]
    for host, items in group(hits, lambda e: e.computer).items():
        yield Finding(
            "wmi_persistence", "WMI event subscription created", "High",
            "T1546.003", "Windows Management Instrumentation Event Subscription", "Persistence", host,
            f"{items[0].get('User', default='Unknown user')} created {len(items)} WMI consumer(s).",
            "WMI can run a program whenever an event happens, without leaving a normal startup entry.",
            "Some monitoring and hardware management tools use WMI consumers.",
            ["Review the command the consumer runs.", "Find the matching filter (19) and binding (21) events.",
             "Remove all three parts if malicious."],
            items, items[0].get("User"),
            details=unique(short(e.get("Destination")) for e in items)[:10])


TRUSTED_LSASS = re.compile(
    r"(?i)^c:\\(windows\\system32\\(svchost|csrss|wininit|winlogon|services|lsm|lsass|smss|wbem\\wmiprvse)\.exe"
    r"|program files( \(x86\))?\\|programdata\\microsoft\\windows defender\\)")


@rule
def lsass_access(events, s):
    hits = []
    for e in pick(events, "Sysmon", 10):
        try:
            can_read = int(e.get("GrantedAccess", default="0"), 16) & 0x10
        except ValueError:
            continue
        if (can_read and e.get("TargetImage").lower().endswith("\\lsass.exe")
                and not TRUSTED_LSASS.search(e.get("SourceImage"))):
            hits.append(e)
    for (host, source), items in group(hits, lambda e: (e.computer, e.get("SourceImage"))).items():
        yield Finding(
            "lsass_access", "Program read password memory (LSASS)", "High",
            "T1003.001", "LSASS Memory", "Credential Access", host,
            f"{source} opened LSASS {len(items)} time(s) with permission to read its memory.",
            "LSASS holds the credentials of logged-on users. Reading it is how many tools steal passwords.",
            "Security products, Task Manager and some monitoring agents.",
            ["Check the program's signature and hash.", "Isolate the host if the program is not trusted.",
             "Reset passwords for users who were logged on."],
            items, details=unique(f"{source} access {e.get('GrantedAccess')}" for e in items)[:5])


@rule
def remote_thread(events, s):
    trusted = re.compile(r"(?i)^c:\\(windows\\system32\\(csrss|wininit|winlogon|services|svchost|smss|wbem\\wmiprvse)\.exe"
                         r"|program files( \(x86\))?\\)")
    hits = [e for e in pick(events, "Sysmon", 8)
            if e.get("SourceImage").lower() != e.get("TargetImage").lower()
            and not trusted.search(e.get("SourceImage"))]
    for (host, source), items in group(hits, lambda e: (e.computer, e.get("SourceImage"))).items():
        targets = unique(e.get("TargetImage") for e in items)
        yield Finding(
            "remote_thread", "Code injected into another process", "High",
            "T1055", "Process Injection", "Stealth", host,
            f"{source} started a thread inside {len(targets)} other program(s).",
            "Malware hides by running its code inside a trusted program.",
            "Debuggers, accessibility tools and some security products.",
            ["Check the source program's signature and hash.",
             "Look for network connections made by the target process.", "Capture memory if you can."],
            items, details=[f"{source} -> {t}" for t in targets[:10]])


# ---------- discovery ----------

DISCOVERY = re.compile(
    r"(?i)\b(whoami|systeminfo|ipconfig|netstat|tasklist|nltest|quser|qwinsta|hostname|dsquery|arp"
    r"|net1?(?:\.exe)?\s+(?:user|group|localgroup|view|share|accounts))\b")


@rule
def discovery_burst(events, s):
    found = {}
    for e, image, _, command, user in processes(events):
        text = (command or image) + " " + (decode_powershell(command) or "")
        names = {re.sub(r"\.exe", "", " ".join(m.lower().split())) for m in DISCOVERY.findall(text)}
        if names and "/add" not in text.lower():
            found.setdefault((e.computer, user), []).append((e, names, short(text.strip(), 200)))
    for (host, user), items in found.items():
        used = set()
        for i, (first, _, _) in enumerate(items):
            window = [x for x in items[i:] if x[0].time - first.time <= timedelta(minutes=5)]
            commands = set().union(*(x[1] for x in window))
            if len(commands) < 3 or id(first) in used:
                continue
            used.update(id(x[0]) for x in window)
            yield Finding(
                "discovery_burst", "Several discovery commands in a short time", "Medium",
                "T1082", "System Information Discovery", "Discovery", host,
                f"{user or 'Unknown user'} ran {len(commands)} different discovery commands within 5 minutes.",
                "After getting in, attackers run these to learn about the machine, users and network.",
                "IT staff troubleshooting, or a login script.",
                ["Check how the user logged on.", "Look for account or file activity straight after.",
                 "Ask the user if they ran these."],
                [x[0] for x in window], user, details=["Commands: " + ", ".join(sorted(commands))])


# ---------- what the tool can detect ----------

COVERAGE += [
    ("Kerberoasting", "4769", [("Security", 4769)]),
    ("AS-REP roasting", "4768", [("Security", 4768)]),
    ("DCSync", "4662", [("Security", 4662)]),
    ("SID history, DSRM password", "4765 or 4794", [("Security", 4765), ("Security", 4794)]),
    ("PsExec-style remote access", "5145", [("Security", 5145)]),
    ("Registry changes", "Sysmon 13", [("Sysmon", 13)]),
    ("Startup folder files", "Sysmon 11", [("Sysmon", 11)]),
    ("WMI persistence", "Sysmon 20", [("Sysmon", 20)]),
    ("LSASS memory access", "Sysmon 10", [("Sysmon", 10)]),
    ("Process injection", "Sysmon 8", [("Sysmon", 8)]),
]

# Technique -> tactic, for the ATT&CK map. Rules not driven by a table are listed by hand.
MAPPED = {
    "T1110.001": "Credential Access", "T1110.003": "Credential Access", "T1078": "Initial Access",
    "T1021.001": "Lateral Movement", "T1021.002": "Lateral Movement", "T1550.002": "Lateral Movement",
    "T1098": "Persistence", "T1098.007": "Persistence", "T1136": "Persistence", "T1543.003": "Persistence",
    "T1053.005": "Persistence", "T1546.003": "Persistence", "T1547.001": "Persistence",
    "T1059.001": "Execution", "T1204.002": "Execution", "T1134.005": "Privilege Escalation",
    "T1003.001": "Credential Access", "T1003.006": "Credential Access", "T1558.003": "Credential Access",
    "T1558.004": "Credential Access", "T1055": "Stealth", "T1082": "Discovery",
    "T1685": "Defense Impairment", "T1685.005": "Defense Impairment",
}
for pattern in COMMAND_PATTERNS + PARENT_PATTERNS + REGISTRY_PATTERNS:
    MAPPED[pattern[-3]] = pattern[-1]

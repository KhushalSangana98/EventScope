"""Step 2: detection rules. Each rule takes the event list and returns findings.

To add a rule: write a function decorated with @rule that returns Finding
objects, then add its "blind spot" line to COVERAGE at the bottom of this file.
MITRE mappings are tested against the ATT&CK data in attack.json. Since v19,
"Defense Evasion" is split into "Stealth" and "Defense Impairment".
More rules (Active Directory, registry, memory) are in detections_advanced.py.
"""
import base64
import binascii
import html
import ipaddress
import re
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from .knowledge import channel_family

SEVERITIES = ["Low", "Medium", "High", "Critical"]


@dataclass
class Settings:
    brute_force_failures: int = 10   # failures for one account
    spray_accounts: int = 5          # different accounts tried from one source
    success_after_failures: int = 5  # failures before a success is suspicious
    window_minutes: int = 10


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    technique: str
    technique_name: str
    tactic: str
    host: str
    what: str
    why: str
    benign: str
    actions: list
    events: list
    user: str = ""
    source: str = ""
    details: list = field(default_factory=list)  # raw text such as command lines

    @property
    def first(self):
        return min(e.time for e in self.events)

    @property
    def last(self):
        return max(e.time for e in self.events)

    @property
    def mitre_url(self):
        return "https://attack.mitre.org/techniques/" + self.technique.replace(".", "/") + "/"


RULES = []


def rule(function):
    RULES.append(function)
    return function


# ---------- helpers ----------

def pick(events, family, *ids):
    return [e for e in events if e.event_id in ids and channel_family(e) == family]


def group(events, key):
    groups = defaultdict(list)
    for e in events:
        groups[key(e)].append(e)
    return groups


def bursts(events, window):
    """Split time-ordered events wherever there is a quiet gap over `window`."""
    out = []
    for e in events:
        if out and e.time - out[-1][-1].time <= window:
            out[-1].append(e)
        else:
            out.append([e])
    return out


def most_in_window(events, window, value=None):
    """Most events (or most different values) inside any sliding window."""
    best = start = 0
    counts = defaultdict(int)
    for end, e in enumerate(events):
        counts[value(e) if value else end] += 1
        while e.time - events[start].time > window:
            old = value(events[start]) if value else start
            counts[old] -= 1
            if not counts[old]:
                del counts[old]
            start += 1
        best = max(best, len(counts))
    return best


def is_public_ip(text):
    try:
        return ipaddress.ip_address(text).is_global
    except ValueError:
        return False


def short(text, limit=600):
    return text if len(text) <= limit else text[:limit] + " ...[cut]"


def unique(items):
    return list(dict.fromkeys(i for i in items if i))


def failed_logons(events):
    """4625, plus Kerberos failures that a domain controller records."""
    out = []
    for e in pick(events, "Security", 4625, 4768, 4771):
        status = e.get("Status").lower()
        if (e.event_id == 4625
                or (e.event_id == 4771 and status == "0x18")    # wrong password
                or (e.event_id == 4768 and status == "0x6")):   # unknown user
            out.append(e)
    return out


def unknown_user(e):
    return (e.get("SubStatus").lower() == "0xc0000064"
            or e.get("Status").lower() == "0xc0000064"
            or (e.event_id == 4768 and e.get("Status").lower() == "0x6"))


def successful_logons(events):
    return [e for e in pick(events, "Security", 4624, 4768)
            if e.event_id == 4624 or e.get("Status").lower() == "0x0"]


def find_sprays(events, s):
    """Bursts from one source that try many accounts. Returns (source, host, burst)."""
    window = timedelta(minutes=s.window_minutes)
    found = []
    for (source, host), items in group(
            failed_logons(events), lambda e: (e.source, e.computer)).items():
        for burst in bursts(items, window):
            named = [e for e in burst if e.target]
            if most_in_window(named, window, lambda e: e.target.lower()) >= s.spray_accounts:
                found.append((source, host, burst))
    return found


# ---------- logon rules ----------

@rule
def brute_force(events, s):
    window = timedelta(minutes=s.window_minutes)
    groups = group(failed_logons(events),
                   lambda e: (e.computer, e.target.lower(), e.source))
    for (host, _, source), items in groups.items():
        for burst in bursts(items, window):
            if most_in_window(burst, window) < s.brute_force_failures:
                continue
            user = burst[0].target or "(blank username)"
            machine = user.endswith("$")
            yield Finding(
                "brute_force", "Repeated failures for a computer account" if machine
                else "Brute force against one account", "Low" if machine else "Medium",
                "T1110.001", "Password Guessing", "Credential Access", host,
                f"{len(burst)} failed logons for {user} from {source or 'an unrecorded source'}.",
                ("Computer accounts have long random passwords, so this is rarely an attack." if machine else
                 "Many failures against one account in a short time suggests password guessing."),
                ("The computer has lost its trust with the domain and needs to rejoin." if machine else
                 "A service, mapped drive or phone still using an old password."),
                ["Check whether any attempt succeeded.",
                 "Identify the source machine and its owner.",
                 "Block the source if it is not legitimate."],
                burst, user, source)


@rule
def password_spray(events, s):
    for source, host, burst in find_sprays(events, s):
        names = unique(e.target for e in burst)
        missing = sum(unknown_user(e) for e in burst)
        enumeration = missing / len(burst) > 0.8
        if enumeration:
            title = "Username guessing (accounts do not exist)"
            why = ("Most attempts used usernames that do not exist, so the attacker is "
                   "guessing names and probably has no valid account yet.")
        else:
            title = "Password spraying across many accounts"
            why = ("A few passwords tried against many accounts avoids account lockout. "
                   "Failures on real accounts mean the attacker knows valid usernames.")
        yield Finding(
            "password_spray", title, "Medium" if enumeration else "High",
            "T1110.003", "Password Spraying", "Credential Access", host,
            f"{len(burst)} failed logons against {len(names)} accounts "
            f"from {source or 'an unrecorded source'}.",
            why,
            "A vulnerability scanner, or a shared server such as a VPN gateway or proxy.",
            ["Check whether any account from this source logged on successfully.",
             "Block or isolate the source.",
             "Reset passwords for any account that succeeded."],
            burst, ", ".join(names[:5]) + (" ..." if len(names) > 5 else ""), source,
            ["Accounts tried: " + ", ".join(names[:50])])


@rule
def success_after_failures(events, s):
    window = timedelta(minutes=30)

    def key_of(e):
        return e.computer, e.target.lower(), e.source

    failures = {key: [(b, [f.time for f in b]) for b in bursts(items, window)]
                for key, items in group(failed_logons(events), key_of).items()}
    sprays = defaultdict(list)
    for source, host, burst in find_sprays(events, s):
        if source:
            sprays[(host, source)].append((burst, [f.time for f in burst]))

    def active(groups, moment):
        """The burst in progress at `moment`, or that ended just before it."""
        for burst, times in groups:
            n = bisect_right(times, moment)      # failures up to this moment
            if n and moment - times[n - 1] <= window:
                return burst, n
        return None, 0

    reported, known = set(), set()
    for ok in successful_logons(events):
        key = key_of(ok)
        if ok.target.endswith("$") or ok.target.upper() == "ANONYMOUS LOGON":
            continue
        burst, n = active(failures.get(key, []), ok.time)
        if n >= s.success_after_failures:
            pattern, severity = f"{n} failed logons for this account", "Critical"
        else:
            tried = n > 0
            burst, n = active(sprays.get((ok.computer, ok.source), []), ok.time)
            # A user who already logged on from here before the attack is probably real.
            if not burst or (key in known and not tried):
                known.add(key)
                continue
            pattern = f"{n} failed logons against several accounts from the same source"
            severity = "Critical" if tried else "High"
        if (key, burst[0].time) in reported:
            continue
        reported.add((key, burst[0].time))
        at_console = ok.get("LogonType") in ("2", "7", "11")
        yield Finding(
            "success_after_failures", "Successful logon after repeated failures",
            "Medium" if at_console else severity,
            "T1078", "Valid Accounts", "Initial Access", ok.computer,
            f"{ok.target} logged on from {ok.source or 'an unrecorded source'} after {pattern}.",
            "The attacker may have found the correct password.",
            "The real user mistyped the password, then got it right"
            + (" (this logon was at the machine itself, which makes that more likely)."
               if at_console else ". Unlikely when failures are fast or numerous."),
            ["Ask the user whether this was them, using a trusted channel.",
             "If not, disable the account and end its sessions.",
             "Review everything this account did after the logon."],
            burst[:n] + [ok], ok.target, ok.source)


@rule
def external_rdp(events, s):
    hits = [e for e in pick(events, "Security", 4624)
            if e.get("LogonType") == "10" and is_public_ip(e.source)]
    for (host, _, source), items in group(
            hits, lambda e: (e.computer, e.target.lower(), e.source)).items():
        yield Finding(
            "external_rdp", "RDP logon from the internet", "High",
            "T1021.001", "Remote Desktop Protocol", "Lateral Movement", host,
            f"{items[0].target} opened {len(items)} RDP session(s) from public IP {source}.",
            "RDP exposed to the internet is a common way in for ransomware groups.",
            "An approved administrator or vendor connecting from a known IP.",
            ["Confirm the logon with the user.",
             "Check the IP's reputation and location.",
             "Put RDP behind a VPN with MFA."],
            items, items[0].target, source)


# ---------- account rules ----------

ADMIN_GROUP_RIDS = ("-512", "-518", "-519", "-544")
ADMIN_GROUP_NAMES = {"administrators", "domain admins", "enterprise admins", "schema admins"}


WINDOWS_ACCOUNTS = {"defaultuser0", "defaultuser1", "wdagutilityaccount", "defaultaccount", "guest"}


def is_admin_group_add(e):
    return (e.get("TargetSid").endswith(ADMIN_GROUP_RIDS)
            or e.target.lower() in ADMIN_GROUP_NAMES)


@rule
def account_changes(events, s):
    """New accounts, admin group additions, and the two combined."""
    created = pick(events, "Security", 4720)
    added = [e for e in pick(events, "Security", 4728, 4732, 4756) if is_admin_group_add(e)]
    by_sid = {e.get("TargetSid"): e for e in created if e.get("TargetSid")}
    combined = set()

    for add in added:
        new = by_sid.get(add.get("MemberSid"))
        fresh = bool(new) and timedelta(0) <= add.time - new.time <= timedelta(hours=24)
        member = add.get("MemberSid")
        name = new.target if new else add.get("MemberName", "MemberSid", default="unknown")
        actor = add.subject or "unknown user"
        by_system = actor.endswith("$")          # done by Windows itself, or by SYSTEM
        if fresh:
            combined.add(id(new))
        title = "New account made administrator" if fresh else "Account added to an admin group"
        severity = "Critical" if fresh else "High"
        benign = "Planned IT work. There should be a matching ticket."
        if by_system:
            title += " by the system account"
            severity = "Medium"
            benign = ("Windows Setup does this when a PC is first set up. An attacker with SYSTEM rights "
                      "looks the same, so compare the time with the PC's setup date.")
        elif member.endswith("-512"):
            title, severity = "Domain Admins added to local Administrators", "Low"
            benign = "Windows does this automatically when a PC joins a domain."
        elif member.startswith("S-1-12-1-"):
            severity = "Medium"
            benign = "Joining a PC to Microsoft Entra ID adds cloud accounts and roles like this."
        yield Finding(
            "admin_group_add", title, severity,
            "T1098.007", "Additional Local or Domain Groups", "Persistence", add.computer,
            (f"{actor} created {name} and added it to {add.target}." if fresh
             else f"{actor} added {name} to {add.target}."),
            "Attackers create or promote accounts so they keep admin access even if the "
            "first stolen account is disabled.", benign,
            ["Look for a change ticket.", "Confirm with the person named as the actor.",
             "If unapproved, disable the account and remove the membership."],
            [new, add] if fresh else [add], name)

    for e in created:
        if id(e) in combined:
            continue
        hidden = e.target.endswith("$")
        builtin = e.subject.endswith("$") and e.target.lower() in WINDOWS_ACCOUNTS
        yield Finding(
            "account_created",
            "Hidden-style user account created" if hidden else
            "Built-in Windows account created" if builtin else "User account created",
            "High" if hidden else "Low" if builtin else "Medium",
            "T1136", "Create Account", "Persistence", e.computer,
            f"{e.subject or 'Unknown user'} created {e.target}.",
            ("A user account ending in $ imitates a computer account and is easy to overlook."
             if hidden else "A new account can be a backdoor."),
            "Windows creates this account itself." if builtin else "Normal onboarding or IT work.",
            ["Look for an onboarding or change ticket.",
             "Check what the account did after creation."],
            [e], e.target)


# ---------- persistence rules ----------

SUSPICIOUS_COMMAND = re.compile(
    r"(?i)(\bcmd(\.exe)?\b|%comspec%|powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript"
    r"|\\users\\|\\temp\\|\\programdata\\(?!microsoft\\windows defender)|\\appdata\\"
    r"|\\perflogs\\|\\\\\.\\pipe\\|\\\\127\.0\.0\.1|admin\$|psexe[c])")


def judge_command(command, name=""):
    """Return (severity, details) for a command that will run by itself."""
    decoded = decode_powershell(command)
    text = command + "\n" + (decoded or "")
    matches = [p for p in COMMAND_PATTERNS if p[0].search(text)]
    details = [short(command)] if command else []
    if decoded:
        details.append("Decoded: " + short(decoded))
    details += unique(f"Matches: {p[1]} ({p[3]})" for p in matches)
    if any(p[2] == "Critical" for p in matches):
        return "Critical", details
    bad = matches or decoded or SUSPICIOUS_COMMAND.search(command) or SUSPICIOUS_COMMAND.search(name)
    return "High" if bad else "Low", details


@rule
def service_installed(events, s):
    ordinary = defaultdict(list)
    for e in pick(events, "System", 7045) + pick(events, "Security", 4697):
        path, name = e.get("ImagePath", "ServiceFileName"), e.get("ServiceName", default="unknown")
        severity, details = judge_command(path, name)
        if severity == "Low":
            ordinary[e.computer].append((e, f"{name}: {short(path, 200)}"))
            continue
        yield Finding(
            "service_installed", "Suspicious service installed", severity,
            "T1543.003", "Windows Service", "Persistence", e.computer,
            f"Service {name} was installed.",
            "Its command or location is unusual for a real service. Services restart with "
            "Windows and often run as SYSTEM.",
            "Admin tools such as PsExec, or software under development.",
            ["Check the file's signature and hash.",
             "Find who installed it and how they logged on.",
             "If malicious, isolate the host before removing it."],
            [e], e.subject or e.get("AccountName"), details=details)
    for host, items in ordinary.items():
        yield Finding(
            "service_installed", "Services installed", "Low",
            "T1543.003", "Windows Service", "Persistence", host,
            f"{len(items)} service(s) installed with no obvious warning signs.",
            "Services survive reboots, so unknown names are still worth a look.",
            "Software and driver installs, which are common.",
            ["Scan the names for anything you do not recognize."],
            [e for e, _ in items], details=["\n".join(unique(t for _, t in items)[:60])])


@rule
def scheduled_task(events, s):
    ordinary = defaultdict(list)
    for e in pick(events, "Security", 4698):
        commands = [" ".join(p for p in pair if p).strip() for pair in re.findall(
            r"(?is)<Command>(.*?)</Command>(?:\s*<Arguments>(.*?)</Arguments>)?", e.get("TaskContent"))]
        severity, details = judge_command(html.unescape("; ".join(commands)))
        if severity == "Low":
            ordinary[e.computer].append((e, f"{e.get('TaskName')}: {details[0] if details else 'no command'}"))
            continue
        yield Finding(
            "scheduled_task", "Suspicious scheduled task created", severity,
            "T1053.005", "Scheduled Task", "Persistence", e.computer,
            f"{e.subject or 'Unknown user'} created task {e.get('TaskName')}.",
            "The task runs a script tool or a file from an unusual place.",
            "Software updaters and IT automation create tasks often.",
            ["Review the task's command and trigger.", "Confirm with the user who created it.",
             "Check whether the task already ran."],
            [e], e.subject, details=details)
    for host, items in ordinary.items():
        yield Finding(
            "scheduled_task", "Scheduled tasks created", "Low",
            "T1053.005", "Scheduled Task", "Persistence", host,
            f"{len(items)} task(s) created with no obvious warning signs.",
            "Tasks can restart malware, so unknown names are still worth a look.",
            "Software updaters and IT automation create tasks often.",
            ["Scan the names for anything you do not recognize."],
            [e for e, _ in items], details=["\n".join(unique(t for _, t in items)[:60])])


# ---------- execution rules ----------

SCRIPT_HOST = re.compile(
    r"(?i)\\(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil)\.exe$")

# A script tool started by one of these parent programs is unusual.
PARENT_PATTERNS = [
    (r"(winword|excel|powerpnt|outlook|onenote|mspub)", "Office app started a script tool", "High",
     "T1204.002", "Malicious File", "Execution"),
    (r"(w3wp|httpd|nginx|php-cgi|tomcat\d*)", "Web server started a script tool (possible web shell)",
     "High", "T1505.003", "Web Shell", "Persistence"),
    (r"sqlservr", "SQL Server started a script tool", "High",
     "T1505.001", "SQL Stored Procedures", "Persistence"),
    (r"(fodhelper|eventvwr|computerdefaults|sdclt|slui)", "Possible UAC bypass", "High",
     "T1548.002", "Bypass User Account Control", "Privilege Escalation"),
    (r"(sethc|utilman|osk|magnify|narrator|displayswitch)", "Login screen tool started a command prompt",
     "Critical", "T1546.008", "Accessibility Features", "Persistence"),
    (r"services", "Service started a script tool", "High",
     "T1569.002", "Service Execution", "Execution"),
    (r"wmiprvse", "WMI started a script tool", "Medium",
     "T1047", "Windows Management Instrumentation", "Execution"),
]
PARENT_PATTERNS = [(re.compile(r"(?i)\\" + p[0] + r"\.exe$"),) + p[1:] for p in PARENT_PATTERNS]

# (pattern, title, severity, technique, name, tactic)
# Bracketed letters, e.g. "mimika[t]z", stop antivirus flagging this source file.
COMMAND_PATTERNS = [
    (r"vssadmin.*delete\s+shadows|wmic.*shadowcopy\s+delete|wbadmin.*delete"
     r"|bcdedit.*recoveryenabled\W+no\b",
     "Backups or recovery being deleted", "Critical",
     "T1490", "Inhibit System Recovery", "Impact"),
    (r"comsvc[s].*(minidump|#\+?24)|procdum[p].*lsass|rdrleakdia[g].*fullmemdmp"
     r"|sekurls[a]::|mimika[t]z",
     "Credential theft from memory", "Critical",
     "T1003.001", "LSASS Memory", "Credential Access"),
    (r"wevtutil(\.exe)?\W+(cl|clear-log)\b|clear-eventlog",
     "Command that clears event logs", "High",
     "T1685.005", "Clear Windows Event Logs", "Defense Impairment"),
    (r"set-mppreference.*-disable\w+\s+(\$true|1)|(sc|net)(\.exe)?\s+stop\s+(windefend|sense)\b",
     "Security tool being disabled", "High",
     "T1685", "Disable or Modify Tools", "Defense Impairment"),
    (r"\\\\127\.0\.0\.1\\(admin|c)\$\\",
     "Remote execution tool pattern (WMI or SMB)", "High",
     "T1047", "Windows Management Instrumentation", "Execution"),
    (r"certutil.*(urlcache|verifyctl)"
     r"|download(string|file|data)\s*\(|(iwr|invoke-webrequest|curl|wget)\b.*\|\s*(iex|invoke-exp)",
     "File or script downloaded by command line", "High",
     "T1105", "Ingress Tool Transfer", "Command and Control"),
    (r"bitsadmin.*/(transfer|addfile|setnotifycmdline)|start-bitstransfer",
     "BITS used to download or run a file", "High", "T1197", "BITS Jobs", "Stealth"),
    (r"mshta(\.exe)?\W.*(https?:|javascript:|vbscript:)",
     "Mshta used to run remote or inline code", "High", "T1218.005", "Mshta", "Stealth"),
    (r"regsvr32.*/i:\s*http", "Regsvr32 used to run remote code", "High",
     "T1218.010", "Regsvr32", "Stealth"),
    (r"rundll32.*javascript:", "Rundll32 used to run script code", "High",
     "T1218.011", "Rundll32", "Stealth"),
    (r"cmstp(\.exe)?\W.*/(s|ni|au)\b", "CMSTP used to run a setup file silently", "High",
     "T1218.003", "CMSTP", "Stealth"),
    (r"\bhh(\.exe)?\W.*(https?:|\\temp\\|\\downloads\\)", "Help file opened from an unusual place", "Medium",
     "T1218.001", "Compiled HTML File", "Stealth"),
    (r"(wmic.*/format:\s*\W*(https?:|\\\\)|\bmsxsl(\.exe)?\W)", "Script hidden in an XSL file", "High",
     "T1220", "XSL Script Processing", "Stealth"),
    (r"certutil.*[-/]decode", "File decoded with certutil", "High",
     "T1140", "Deobfuscate/Decode Files or Information", "Stealth"),
    (r"\battrib(\.exe)?\W.*\+[hs]\b", "File hidden with attrib", "Medium",
     "T1564.001", "Hidden Files and Directories", "Stealth"),
    (r"\breg(\.exe)?\W+save\W.*\\(sam|system|security)\b", "Password database (SAM) copied", "Critical",
     "T1003.002", "Security Account Manager", "Credential Access"),
    (r"ntdsutil.*\bifm\b|\bntds\.dit\b", "Domain password database (NTDS) copied", "Critical",
     "T1003.003", "NTDS", "Credential Access"),
    (r"\bwmic\b.*process\s+call\s+create", "Process started through WMI", "Medium",
     "T1047", "Windows Management Instrumentation", "Execution"),
    (r"schtasks(\.exe)?\W.*/create", "Scheduled task created by command line", "Medium",
     "T1053.005", "Scheduled Task", "Persistence"),
    (r"\breg(\.exe)?\W+add\W.*\\currentversion\\run", "Startup entry added by command line", "High",
     "T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),
    (r"psexe[c](64)?(\.exe)?\W.*\\\\\w", "PsExec used to run commands remotely", "Medium",
     "T1569.002", "Service Execution", "Execution"),
    (r"netsh.*portproxy\W+add", "Port forwarding set up", "High",
     "T1090", "Proxy", "Command and Control"),
    (r"netsh.*(firewall.*\bstate\W+off|firewall\W+set\W+opmode.*disable)", "Windows Firewall turned off", "High",
     "T1686.003", "Windows Host Firewall", "Defense Impairment"),
    (r"auditpol.*(/clear|:disable)|wevtutil(\.exe)?\W+(sl|set-log)\W.*/e:false|(sc|net)(\.exe)?\s+stop\s+\W?eventlog",
     "Windows logging turned off", "High",
     "T1685.001", "Disable or Modify Windows Event Log", "Defense Impairment"),
    (r"(powershell|pwsh).*scriptblock\]::create.*frombase64string",
     "Compressed or hidden PowerShell script", "High",
     "T1027", "Obfuscated Files or Information", "Stealth"),
    (r"\bnet1?(\.exe)?\s+user\s+.*/add|\bnet1?(\.exe)?\s+localgroup\s+administrators\s+.*/add",
     "Account created or promoted by command line", "High",
     "T1136", "Create Account", "Persistence"),
]
COMMAND_PATTERNS = [(re.compile("(?is)" + p[0]),) + p[1:] for p in COMMAND_PATTERNS]


def decode_powershell(command):
    """Return the hidden script if the command uses -EncodedCommand, else None."""
    if not re.search(r"(?i)powershell|pwsh", command):
        return None
    for flag, blob in re.findall(r"(?i)[-/\u2013]([a-z]+)\s+[\"']?([a-z0-9+/=]{16,})", command):
        # PowerShell accepts any shortened form: -e, -ec, -enc, -EncodedCommand
        if flag.lower() != "ec" and not "encodedcommand".startswith(flag.lower()):
            continue
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4))
            return raw.decode("utf-16-le", errors="replace")
        except (binascii.Error, ValueError):
            return "(could not decode)"
    return None


def processes(events):
    """Yield (event, image, parent, command line, user) for 4688 and Sysmon 1."""
    for e in pick(events, "Security", 4688):
        yield (e, e.get("NewProcessName"), e.get("ParentProcessName"),
               e.get("CommandLine"), e.subject)
    for e in pick(events, "Sysmon", 1):
        yield e, e.get("Image"), e.get("ParentImage"), e.get("CommandLine"), e.get("User")


@rule
def suspicious_process(events, s):
    hits = defaultdict(lambda: {"events": [], "details": []})
    for e, image, parent, command, user in processes(events):
        decoded = decode_powershell(command)
        matched = []
        if decoded is not None:
            matched.append(("Encoded PowerShell command", "High", "T1059.001",
                            "PowerShell", "Execution"))
        if SCRIPT_HOST.search(image):
            matched += [p[1:] for p in PARENT_PATTERNS if p[0].search(parent)]
        text = command + "\n" + (decoded or "")
        matched += [p[1:] for p in COMMAND_PATTERNS if p[0].search(text)]
        for match in matched:
            hit = hits[(match, e.computer, user)]
            hit["events"].append(e)
            hit["details"].append(short(command or image))
            if decoded:
                hit["details"].append("Decoded: " + short(decoded))
    for ((title, severity, tid, tname, tactic), host, user), hit in hits.items():
        count = len(hit["events"])
        yield Finding(
            "suspicious_process", title, severity, tid, tname, tactic, host,
            f"{count} matching process{'es' if count > 1 else ''} run by {user or 'unknown user'}.",
            "Attackers use built-in Windows tools like this because they blend in with "
            "normal activity.",
            "Admin scripts, management agents and security testing can look the same.",
            ["Read the full command below.", "Check the parent process and how the user logged on.",
             "Look for files, connections or accounts created right after it."],
            hit["events"], user, details=unique(hit["details"])[:10])


SCRIPT_PATTERNS = [re.compile("(?is)" + p) for p in (
    r"mimika[t]z|sekurls[a]", r"minidumpwritedum[p]", r"amsi(utils|initfailed|scanbuffer)",
    r"download(string|file|data)\s*\(", r"virtualallo[c]|createremotethrea[d]",
    r"frombase64string.{0,400}(iex|invoke-expression|assembly\]::load)"
    r"|(iex|invoke-expression|scriptblock\]::create).{0,400}frombase64string",
    r"(?:['\"]\s*\)*\s*\+\s*\(*\s*['\"].{0,40}?){12}",     # words split up: 'ne'+'w-'+'item'
    r"promptforcredential.{0,600}getnetworkcredential",  # fake password box
    r"invoke-(bloodhoun[d]|kerberoas[t]|shellcod[e]|phan[t]0m|reflectivepeinjectio[n])",
)]


@rule
def suspicious_script(events, s):
    # Long scripts are logged in numbered parts, so join them before searching.
    blocks = group(pick(events, "PowerShell", 4104),
                   lambda e: (e.computer, e.get("ScriptBlockId") or e.record_id))
    by_host = defaultdict(list)
    for (host, _), parts in blocks.items():
        parts.sort(key=lambda e: int(e.get("MessageNumber", default="1")))
        text = "".join(e.get("ScriptBlockText") for e in parts)
        matches = [m.group(0) for m in (p.search(text) for p in SCRIPT_PATTERNS) if m]
        if matches:
            by_host[host].append((parts, matches, text))
    for host, scripts in by_host.items():
        yield Finding(
            "suspicious_script", "Suspicious PowerShell script", "High",
            "T1059.001", "PowerShell", "Execution", host,
            f"{len(scripts)} script block(s) contain code often used in attacks.",
            "Script block logging records what PowerShell really ran, even if the command "
            "line was hidden.",
            "Some admin and installer scripts also download files or decode data.",
            ["Read the script and find where it came from.",
             "Check any URLs or IPs it contacts.",
             "Match its time with process and logon events."],
            [e for parts, _, _ in scripts for e in parts],
            details=["Matched: " + ", ".join(unique(short(" ".join(m.split()), 60)
                     for _, ms, _ in scripts for m in ms))]
            + [short(text) for _, _, text in scripts[:5]])


# ---------- defense rules ----------

@rule
def log_cleared(events, s):
    for e in pick(events, "Security", 1102) + pick(events, "System", 104):
        log = "Security" if e.event_id == 1102 else e.get("Channel", default="unknown")
        yield Finding(
            "log_cleared", f"{log} log cleared", "High",
            "T1685.005", "Clear Windows Event Logs", "Defense Impairment", e.computer,
            f"{e.subject or 'Unknown user'} cleared the {log} log.",
            "Attackers clear logs to hide evidence. Events from before this time may be missing.",
            "An administrator clearing logs on a test machine. Rare in production.",
            ["Ask the user why the log was cleared.",
             "Get earlier events from the SIEM or a backup.",
             "Review what this account did before and after."],
            [e], e.subject)


@rule
def defender_alert(events, s):
    for (host, threat), items in group(pick(events, "Defender", 1116),
                                       lambda e: (e.computer, e.get("Threat Name"))).items():
        yield Finding(
            "defender_alert", "Microsoft Defender detected malware", "High",
            "T1204.002", "Malicious File", "Execution", host,
            f"Defender detected {threat or 'a threat'} {len(items)} time(s).",
            "A detection does not prove the threat was removed or that nothing else ran.",
            "Security tools and unwanted-software detections.",
            ["Confirm the threat was removed (event 1117).",
             "Find how the file arrived.", "Search other machines for the same file."],
            items, items[0].get("Detection User"),
            details=unique(e.get("Path") for e in items)[:10])
    for e in pick(events, "Defender", 5001):
        yield Finding(
            "defender_alert", "Defender real-time protection turned off", "High",
            "T1685", "Disable or Modify Tools", "Defense Impairment", e.computer,
            "Real-time protection was disabled.",
            "Attackers turn off protection before running tools that would be caught.",
            "Installing another antivirus product, or IT troubleshooting.",
            ["Turn protection back on.", "Find which account made the change."], [e])


# ---------- running everything ----------

def run_all(events, settings=None):
    settings = settings or Settings()
    findings = [f for r in RULES for f in r(events, settings)]
    findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.first))
    return findings


def verdict(findings):
    """Return (label, reason). It guides an analyst; it does not replace one."""
    levels = [f.severity for f in findings]
    if "Critical" in levels:
        n = levels.count("Critical")
        return "Likely malicious", f"{n} critical finding{'s' if n > 1 else ''}. Investigate now."
    if "High" in levels:
        n = levels.count("High")
        return "Suspicious", (f"{n} high-severity finding{'s' if n > 1 else ''}. "
                              "Confirm whether the activity was approved.")
    if "Medium" in levels:
        return "Needs review", "Unusual activity that may be normal. Check it against tickets."
    return "No attack pattern found", ("None of the rules found a clear attack pattern. "
                                       "This does not prove the machine is clean.")


# What each rule group needs. If the events are missing, the rule was blind.
COVERAGE = [
    ("Brute force and spraying", "4625, 4771 or 4768",
     [("Security", 4625), ("Security", 4771), ("Security", 4768)]),
    ("Logon after failures, internet RDP", "4624", [("Security", 4624)]),
    ("New accounts", "4720", [("Security", 4720)]),
    ("Admin group changes", "4728, 4732 or 4756",
     [("Security", 4728), ("Security", 4732), ("Security", 4756)]),
    ("New services", "7045 or 4697", [("System", 7045), ("Security", 4697)]),
    ("Scheduled tasks", "4698", [("Security", 4698)]),
    ("Suspicious processes", "4688 or Sysmon 1", [("Security", 4688), ("Sysmon", 1)]),
    ("PowerShell scripts", "4104", [("PowerShell", 4104)]),
    ("Log clearing", "1102 or 104", [("Security", 1102), ("System", 104)]),
    ("Defender alerts", "1116 or 5001", [("Defender", 1116), ("Defender", 5001)]),
]


def coverage(events):
    counts = defaultdict(int)
    commands = 0
    for e in events:
        counts[(channel_family(e), e.event_id)] += 1
        if e.event_id in (1, 4688) and e.get("CommandLine"):
            commands += 1
    rows = []
    for name, needs, keys in COVERAGE:
        n = sum(counts[k] for k in keys)
        note = "Checked" if n else "No such events in these logs"
        if name == "Suspicious processes" and n and not commands:
            note = "Partly checked: command lines are not being logged"
        rows.append({"Detection": name, "Needs event": needs, "Events found": n, "Status": note})
    return rows


from . import detections_advanced  # noqa: E402,F401  (adds more rules to RULES)

"""Reference data: what event IDs, logon types and failure codes mean."""

EVENT_NAMES = {
    ("Security", 1102): "Security log cleared",
    ("Security", 4624): "Successful logon",
    ("Security", 4625): "Failed logon",
    ("Security", 4634): "Logoff",
    ("Security", 4647): "User-initiated logoff",
    ("Security", 4648): "Logon with explicit credentials",
    ("Security", 4662): "Directory object accessed",
    ("Security", 4672): "Special privileges assigned",
    ("Security", 4688): "Process created",
    ("Security", 4697): "Service installed",
    ("Security", 4698): "Scheduled task created",
    ("Security", 4699): "Scheduled task deleted",
    ("Security", 4702): "Scheduled task updated",
    ("Security", 4720): "User account created",
    ("Security", 4722): "User account enabled",
    ("Security", 4723): "Password change attempt",
    ("Security", 4724): "Password reset attempt",
    ("Security", 4725): "User account disabled",
    ("Security", 4726): "User account deleted",
    ("Security", 4728): "Member added to global group",
    ("Security", 4732): "Member added to local group",
    ("Security", 4738): "User account changed",
    ("Security", 4740): "Account locked out",
    ("Security", 4756): "Member added to universal group",
    ("Security", 4765): "SID history added",
    ("Security", 4768): "Kerberos TGT requested",
    ("Security", 4769): "Kerberos service ticket requested",
    ("Security", 4771): "Kerberos pre-authentication failed",
    ("Security", 4776): "NTLM credential validation",
    ("Security", 4794): "DSRM password set attempt",
    ("Security", 5140): "Network share accessed",
    ("Security", 5145): "Network share object checked",
    ("System", 104): "Event log cleared",
    ("System", 7036): "Service changed state",
    ("System", 7045): "Service installed",
    ("PowerShell", 4103): "PowerShell module activity",
    ("PowerShell", 4104): "PowerShell script block",
    ("Defender", 1116): "Malware detected",
    ("Defender", 1117): "Malware action taken",
    ("Defender", 5001): "Real-time protection disabled",
    ("Sysmon", 1): "Process created",
    ("Sysmon", 3): "Network connection",
    ("Sysmon", 7): "Image loaded",
    ("Sysmon", 8): "Remote thread created",
    ("Sysmon", 10): "Process accessed",
    ("Sysmon", 11): "File created",
    ("Sysmon", 12): "Registry object created or deleted",
    ("Sysmon", 13): "Registry value set",
    ("Sysmon", 19): "WMI filter created",
    ("Sysmon", 20): "WMI consumer created",
    ("Sysmon", 21): "WMI filter bound to consumer",
    ("Sysmon", 22): "DNS query",
}

LOGON_TYPES = {
    "2": "Interactive (at the keyboard)", "3": "Network", "4": "Batch",
    "5": "Service", "7": "Unlock", "8": "NetworkCleartext",
    "9": "NewCredentials (runas /netonly)", "10": "RemoteInteractive (RDP)",
    "11": "CachedInteractive",
}

FAILURE_CODES = {
    "0xc0000064": "username does not exist",
    "0xc000006a": "wrong password",
    "0xc000006d": "bad username or password",
    "0xc000006f": "outside allowed hours",
    "0xc0000070": "workstation not allowed",
    "0xc0000071": "password expired",
    "0xc0000072": "account disabled",
    "0xc0000193": "account expired",
    "0xc0000224": "must change password",
    "0xc0000234": "account locked",
}


def channel_family(event):
    """Short name for the log an event came from."""
    if event.is_sysmon:
        return "Sysmon"
    name = event.channel.lower()
    if "powershell" in name:
        return "PowerShell"
    if "windows defender" in name:
        return "Defender"
    return event.channel


def event_name(event):
    return EVENT_NAMES.get((channel_family(event), event.event_id), "Other event")


def summarize(event):
    """One line describing an event, for timelines and tables."""
    family, eid = channel_family(event), event.event_id
    source = f" from {event.source}" if event.source else ""
    if family == "Security":
        if eid in (4624, 4625):
            kind = LOGON_TYPES.get(event.get("LogonType"), "unknown type")
            text = f"{event.target or 'unknown user'}{source}, type {event.get('LogonType', default='?')} {kind}"
            if eid == 4625:
                code = event.get("SubStatus").lower()
                if code in ("", "0x0", "0x00000000"):
                    code = event.get("Status").lower()
                text += f": {FAILURE_CODES.get(code, code)}"
            return text
        if eid == 4688:
            return event.get("CommandLine", "NewProcessName")
        if eid in (4728, 4732, 4756):
            member = event.get("MemberName", "MemberSid", default="unknown member")
            return f"{event.subject} added {member} to {event.target}"
        if eid in (4720, 4722, 4724, 4725, 4726, 4738):
            return f"{event.subject} acted on {event.target}"
        if eid in (4697, 4698, 4699, 4702):
            return f"{event.get('ServiceName', 'TaskName')} {event.get('ServiceFileName')}".strip()
        if eid == 5145:
            return f"{event.subject}{source}: {event.get('ShareName')} {event.get('RelativeTargetName')}"
        if eid == 4769:
            return f"{event.target}{source}, service {event.get('ServiceName')}"
        if eid in (4768, 4771, 4776):
            return f"{event.target}{source}, status {event.get('Status', default='?')}"
    if eid in (104, 1102):
        return f"Cleared by {event.subject or 'unknown user'}"
    if family == "System" and eid == 7045:
        return f"{event.get('ServiceName')}: {event.get('ImagePath')}"
    if family == "Sysmon" and eid == 1:
        return event.get("CommandLine", "Image")
    if family == "Sysmon" and eid in (8, 10):
        return f"{event.get('SourceImage')} -> {event.get('TargetImage')} {event.get('GrantedAccess')}".strip()
    if family == "Sysmon" and eid in (12, 13):
        return f"{event.get('TargetObject')} = {event.get('Details')}"
    if family == "Sysmon" and eid == 11:
        return event.get("TargetFilename")
    if family == "Sysmon" and eid == 20:
        return event.get("Destination", "Name")
    if family == "PowerShell" and eid == 4104:
        return " ".join(event.get("ScriptBlockText").split())
    if family == "Defender":
        return event.get("Threat Name")
    return event.target or event.subject

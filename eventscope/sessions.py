"""Follow a Logon ID: everything one user did between logon and logoff."""
from dataclasses import dataclass, field

from .detections import SEVERITIES
from .knowledge import LOGON_TYPES, channel_family

# Windows' own always-on sessions: SYSTEM, LOCAL SERVICE, NETWORK SERVICE
BUILT_IN = {0, 0x3E4, 0x3E5, 0x3E7}


def number(value):
    """Logon and process IDs appear as '0x5a1f3' or as plain numbers."""
    try:
        return int(str(value), 0)
    except ValueError:
        return 0


@dataclass
class Session:
    host: str
    logon_id: int
    user: str = ""
    logon_type: str = ""
    source: str = ""
    logon: object = None        # the 4624 event, if it is in the logs
    logoff: object = None
    admin: bool = False
    linked: int = 0             # the paired admin / normal session
    events: list = field(default_factory=list)
    severity: str = ""
    findings: list = field(default_factory=list)

    @property
    def start(self):
        return self.events[0].time

    @property
    def end(self):
        return self.events[-1].time

    @property
    def kind(self):
        if not self.logon_type:
            return "Logon not in these logs"
        return f"Type {self.logon_type} {LOGON_TYPES.get(self.logon_type, '')}".strip()

    @property
    def actions(self):
        """Events other than the logon and logoff themselves."""
        return [e for e in self.events if e is not self.logon and e is not self.logoff
                and not (e.event_id == 4672 and channel_family(e) == "Security")]


def build(events, findings):
    open_now, done, process_logon = {}, [], {}

    def current(host, logon_id):
        key = (host, logon_id)
        if key not in open_now:
            open_now[key] = Session(host, logon_id)
            done.append(open_now[key])
        return open_now[key]

    for e in events:
        family = channel_family(e)
        if family == "Security":
            if e.event_id == 4624:
                logon_id = number(e.get("TargetLogonId"))
                if logon_id in BUILT_IN:
                    continue
                old = open_now.get((e.computer, logon_id))
                if old and (old.logon or old.logoff):      # IDs are reused after a restart
                    del open_now[(e.computer, logon_id)]
                s = current(e.computer, logon_id)
                s.logon, s.user, s.source = e, e.target, e.source
                s.logon_type = e.get("LogonType")
                s.linked = number(e.get("TargetLinkedLogonId"))
                s.admin = s.admin or e.get("ElevatedToken") == "%%1842"
                s.events.append(e)
                continue
            if e.event_id in (4634, 4647):
                logon_id = number(e.get("TargetLogonId"))
                if (e.computer, logon_id) in open_now:
                    s = open_now[(e.computer, logon_id)]
                    s.logoff = e
                    s.events.append(e)
                continue
            logon_id = number(e.get("SubjectLogonId"))
            user = e.get("SubjectUserName")
        elif family == "Sysmon":
            guid = e.get("ProcessGuid", "SourceProcessGUID", "SourceProcessGuid")
            if e.event_id == 1:
                process_logon[(e.computer, guid)] = (number(e.get("LogonId")), e.get("User"))
            logon_id, user = process_logon.get((e.computer, guid), (0, ""))
        elif e.get("SubjectLogonId"):
            logon_id, user = number(e.get("SubjectLogonId")), e.get("SubjectUserName")
        else:
            continue
        if logon_id in BUILT_IN:
            continue
        s = current(e.computer, logon_id)
        s.user = s.user or user
        s.admin = s.admin or e.event_id == 4672
        s.events.append(e)

    flagged = {}
    for f in findings:                                   # sorted worst first
        for e in f.events:
            flagged.setdefault(id(e), []).append(f)
    for s in done:
        found = {id(f): f for e in s.events for f in flagged.get(id(e), [])}
        s.findings = sorted(found.values(), key=lambda f: -SEVERITIES.index(f.severity))
        s.severity = s.findings[0].severity if s.findings else ""
    return sorted((s for s in done if s.events), key=lambda s: (
        -SEVERITIES.index(s.severity) if s.severity else 1, -len(s.actions), s.start))

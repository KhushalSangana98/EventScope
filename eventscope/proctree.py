"""Work out which program started which, from 4688 or Sysmon event 1."""
from dataclasses import dataclass, field

from .detections import SEVERITIES
from .knowledge import channel_family
from .sessions import number


@dataclass
class Node:
    image: str
    pid: int
    host: str
    event: object = None        # None when the parent's own start was not logged
    parent: object = None
    children: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    show: bool = False

    @property
    def name(self):
        return self.image.replace("/", "\\").rsplit("\\", 1)[-1] or "unknown"

    @property
    def command(self):
        return self.event.get("CommandLine") if self.event else ""

    @property
    def user(self):
        return self.event.get("User", "SubjectUserName") if self.event else ""

    @property
    def severity(self):
        return self.findings[0].severity if self.findings else ""


def build(events, findings):
    flagged = {}
    for f in findings:                                   # sorted worst first
        for e in f.events:
            flagged.setdefault(id(e), []).append(f)
    # Sysmon has unique process GUIDs, so prefer it when a computer has both.
    sysmon_hosts = {e.computer for e in events if e.event_id == 1 and channel_family(e) == "Sysmon"}
    by_guid, running, stubs, roots = {}, {}, {}, []

    def attach(node, parent):
        node.parent = parent
        parent.children.append(node)

    def stub(key, image, pid, host):
        if key not in stubs:
            stubs[key] = Node(image, pid, host)
            roots.append(stubs[key])
        return stubs[key]

    for e in events:
        family = channel_family(e)
        host = e.computer
        if family == "Sysmon":
            guid = e.get("ProcessGuid", "SourceProcessGUID", "SourceProcessGuid")
            if e.event_id == 1:
                node = Node(e.get("Image"), number(e.get("ProcessId")), host, e)
                parent = by_guid.get((host, e.get("ParentProcessGuid"))) or stub(
                    (host, e.get("ParentProcessGuid")), e.get("ParentImage"),
                    number(e.get("ParentProcessId")), host)
                attach(node, parent)
                by_guid[(host, guid)] = node
            else:
                node = by_guid.get((host, guid))
            if node:                                     # e.g. LSASS access by this process
                node.findings += [f for f in flagged.get(id(e), []) if f not in node.findings]
        elif family == "Security" and host not in sysmon_hosts:
            if e.event_id == 4688:
                pid, creator = number(e.get("NewProcessId")), number(e.get("ProcessId"))
                node = Node(e.get("NewProcessName"), pid, host, e)
                parent = running.get((host, creator))
                expected = e.get("ParentProcessName")
                if parent and expected and parent.image.lower() != expected.lower():
                    parent = None                        # the process ID was reused
                attach(node, parent or stub((host, creator, expected.lower()), expected, creator, host))
                node.findings = list(flagged.get(id(e), []))
                running[(host, pid)] = node
            elif e.event_id == 4689:
                running.pop((host, number(e.get("ProcessId"))), None)
    for node in walk(roots):
        node.findings.sort(key=lambda f: -SEVERITIES.index(f.severity))
    return roots


def walk(nodes):
    """Every node, without recursion so that very deep trees are safe."""
    stack = list(reversed(nodes))
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def mark(roots, query="", only_findings=True):
    """Choose what to show: matches, everything they started, and what started them."""
    query = query.lower()
    for node in walk(roots):
        inherited = node.parent is not None and getattr(node.parent, "inside", False)
        match = (not only_findings or bool(node.findings)) and (
            not query or query in f"{node.image} {node.command} {node.user} {node.pid}".lower())
        node.inside = match or inherited
        node.show = node.inside
        if match:
            above = node.parent
            while above and not above.show:
                above.show = True
                above = above.parent
    visible = [r for r in roots if r.show]
    worst = lambda r: max((SEVERITIES.index(n.severity) for n in walk([r]) if n.severity), default=-1)
    return sorted(visible, key=lambda r: -worst(r))

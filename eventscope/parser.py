"""Step 1: turn .evtx files into simple Event objects.

An .evtx file is binary XML. The `evtx` library decodes it to JSON; this module
flattens that JSON so the rules can ask simple questions such as
"what is the source IP?" without caring about the file format.
"""
import io
import json
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone

from evtx import PyEvtxParser

MAX_EVENTS = 150_000  # keeps memory within free hosting limits


@dataclass
class Event:
    time: datetime          # always UTC
    event_id: int
    channel: str            # e.g. Security, System
    provider: str
    computer: str
    record_id: int
    data: dict = field(default_factory=dict)

    def get(self, *names, default=""):
        """Return the first field that has a real value ('-' means empty)."""
        for name in names:
            value = self.data.get(name)
            if value not in (None, "", "-"):
                return str(value)
        return default

    @property
    def target(self):
        """The account acted on."""
        return self.get("TargetUserName")

    @property
    def subject(self):
        """The account that performed the action."""
        return self.get("SubjectUserName", "User", "Detection User")

    @property
    def source(self):
        """Where a logon came from: IP address, else workstation name."""
        ip = self.get("IpAddress")
        if ip.lower().startswith("::ffff:"):
            ip = ip[7:]
        return ip or self.get("WorkstationName", "Workstation")

    @property
    def is_sysmon(self):
        return "sysmon" in (self.channel + self.provider).lower()


@dataclass
class ParseResult:
    events: list
    total: int = 0          # records read from the file
    bad_records: int = 0    # records that could not be decoded
    dropped: int = 0        # oldest records dropped because of MAX_EVENTS


class NotAnEvtxFile(ValueError):
    pass


def _text(value):
    """Values are plain, or wrapped as {'#text': value, '#attributes': ...}."""
    if isinstance(value, dict):
        return _text(value.get("#text", ""))
    if isinstance(value, list):
        return ", ".join(str(_text(v)) for v in value)
    return value


def _flatten(node, out):
    for key, value in (node or {}).items():
        if key == "#attributes":
            continue
        if isinstance(value, dict) and "#text" not in value:
            _flatten(value, out)
        else:
            out[key] = _text(value)
    return out


def _parse_time(text):
    # Windows stores 7 decimal places; Python accepts 6.
    text = text.rstrip("Z")
    if "." in text:
        head, fraction = text.split(".")
        text = f"{head}.{fraction[:6]:0<6}"
    return datetime.fromisoformat(text).replace(tzinfo=timezone.utc)


def _to_event(raw_json):
    root = json.loads(raw_json)["Event"]
    system = root["System"]
    data = {}
    for section in ("EventData", "UserData"):
        if isinstance(root.get(section), dict):
            _flatten(root[section], data)
    return Event(
        time=_parse_time(system["TimeCreated"]["#attributes"]["SystemTime"]),
        event_id=int(_text(system["EventID"])),
        channel=str(_text(system.get("Channel")) or ""),
        provider=str(system.get("Provider", {}).get("#attributes", {}).get("Name") or ""),
        computer=str(_text(system.get("Computer")) or "unknown"),
        record_id=int(_text(system.get("EventRecordID")) or 0),
        data=data,
    )


def parse_evtx(content: bytes, max_events: int = MAX_EVENTS) -> ParseResult:
    if not content.startswith(b"ElfFile\x00"):
        raise NotAnEvtxFile("This is not a valid .evtx file (wrong file signature).")
    try:
        records = iter(PyEvtxParser(io.BytesIO(content)).records_json())
    except Exception as exc:
        raise NotAnEvtxFile(f"The file is damaged and could not be opened: {exc}") from exc

    kept = deque(maxlen=max_events)  # keeps the newest events
    good = bad = 0
    while True:
        try:
            record = next(records)
        except StopIteration:
            break
        except Exception:            # one damaged record must not stop the analysis
            bad += 1
            if bad > 10_000:
                break
            continue
        try:
            kept.append(_to_event(record["data"]))
            good += 1
        except (KeyError, TypeError, ValueError, AttributeError):
            bad += 1
    return ParseResult(list(kept), good + bad, bad, good - len(kept))


def merge(results):
    """Combine several files into one ordered list, without duplicates."""
    seen, merged = set(), []
    for result in results:
        for e in result.events:
            key = (e.computer, e.channel, e.record_id, e.time, e.event_id)
            if key not in seen:
                seen.add(key)
                merged.append(e)
    merged.sort(key=lambda e: (e.time, e.record_id))
    return merged

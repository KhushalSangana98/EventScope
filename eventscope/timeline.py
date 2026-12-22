"""Step 3: put the evidence in time order, folding repeats into one row."""
from .knowledge import event_name, summarize


def build(findings):
    severity = {}
    for f in reversed(findings):             # findings are sorted worst first
        for e in f.events:
            severity[id(e)] = (e, f.severity)
    return rows_for(severity.values())


def rows_for(pairs):
    """Turn (event, severity) pairs into display rows."""
    rows = []
    for e, level in sorted(pairs, key=lambda p: (p[0].time, p[0].record_id)):
        key = (e.event_id, e.computer, e.target.lower(), e.source, summarize(e))
        if rows and rows[-1]["key"] == key:
            rows[-1]["count"] += 1
            rows[-1]["end"] = e.time
            continue
        rows.append({"key": key, "start": e.time, "end": e.time, "count": 1,
                     "event_id": e.event_id, "name": event_name(e),
                     "computer": e.computer, "summary": summarize(e), "severity": level})
    return rows

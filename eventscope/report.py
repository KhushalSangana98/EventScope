"""Step 4: the downloadable incident report (HTML) and findings list (CSV).

Log contents can be written by an attacker, so everything is escaped.
"""
import csv
import io
from html import escape

from . import notes as case_notes

STYLE = """
body{font:16px/1.55 system-ui,'Segoe UI',sans-serif;color:#1c2430;max-width:920px;margin:40px auto;padding:0 20px}
h1{margin-bottom:0}h2{margin-top:2em}h3{margin:0 0 .3em}
table{border-collapse:collapse;width:100%;font-size:14px}
td,th{border-bottom:1px solid #d5dbe3;padding:7px 9px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
.finding{border:1px solid #d5dbe3;border-radius:8px;padding:16px 18px;margin:14px 0;break-inside:avoid}
.sev{font-weight:700}.Critical{color:#a3123a}.High{color:#a84300}.Medium{color:#7a5a00}.Low{color:#46566a}
pre{background:#f2f4f7;padding:10px;border-radius:6px;white-space:pre-wrap;overflow-wrap:anywhere;font-size:13px}
.muted{color:#56637a}
"""


def html_report(verdict, findings, timeline, coverage, files, event_count, fmt, zone,
                notes=None, hidden=()):
    label, reason = verdict
    e = lambda v: escape(str(v))
    out = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>EventScope report</title>"
           f"<style>{STYLE}</style></head><body><h1>EventScope report</h1>"
           f"<p class='muted'>{e(', '.join(files))}<br>{event_count:,} events analyzed. "
           f"Times are in {e(zone)}.</p>"
           f"<h2>Verdict: {e(label)}</h2><p>{e(reason)}</p>"]
    if notes and (notes["summary"] or notes["analyst"] or notes["conclusion"] != "Open"):
        out.append(f"<h2>Analyst conclusion: {e(notes['conclusion'])}</h2>"
                   + (f"<p style='white-space:pre-wrap'>{e(notes['summary'])}</p>" if notes["summary"] else "")
                   + (f"<p class='muted'>Case {e(notes['case'])}, reviewed by {e(notes['analyst'])}</p>"
                      if notes["analyst"] else ""))
    out.append(f"<h2>Findings ({len(findings)})</h2>")
    for f in findings:
        details = "".join(f"<pre>{e(d)}</pre>" for d in f.details)
        actions = "".join(f"<li>{e(a)}</li>" for a in f.actions)
        mark = case_notes.decision(notes, f) if notes else {"decision": "Not reviewed", "note": ""}
        review = (f"<p><b>Analyst decision:</b> {e(mark['decision'])}"
                  + (f". {e(mark['note'])}" if mark["note"] else "") + "</p>"
                  if mark["decision"] != "Not reviewed" or mark["note"] else "")
        out.append(
            f"<div class='finding'><h3>{e(f.title)}</h3>"
            f"<p><span class='sev {f.severity}'>{f.severity}</span> &middot; "
            f"<a href='{e(f.mitre_url)}'>{e(f.technique)} {e(f.technique_name)}</a> "
            f"({e(f.tactic)})<br><span class='muted'>{e(f.host)} &middot; "
            f"{fmt(f.first)} to {fmt(f.last)}</span></p>"
            f"<p>{e(f.what)}</p>{details}{review}<p><b>Why it matters:</b> {e(f.why)}</p>"
            f"<p><b>Could be normal if:</b> {e(f.benign)}</p><b>Next steps</b><ul>{actions}</ul></div>")
    rows = "".join(
        f"<tr><td>{fmt(r['start'])}</td><td>{r['event_id']}</td><td>{e(r['name'])}</td>"
        f"<td>{r['count']}</td><td>{e(r['computer'])}</td><td>{e(r['summary'][:300])}</td></tr>"
        for r in timeline[:500])
    out.append("<h2>Timeline</h2><table><tr><th>Time</th><th>ID</th><th>Event</th><th>Count</th>"
               f"<th>Computer</th><th>Detail</th></tr>{rows}</table>")
    if len(timeline) > 500:
        out.append(f"<p>First 500 of {len(timeline):,} rows shown.</p>")
    rows = "".join("<tr>" + "".join(f"<td>{e(v)}</td>" for v in r.values()) + "</tr>"
                   for r in coverage)
    if hidden:
        rows = "".join(f"<tr><td>{e(f.severity)}</td><td>{e(f.title)}</td><td>{e(f.what)}</td><td>{e(entry['reason'])}</td></tr>"
                       for f, entry in hidden)
        out.append(f"<h2>Hidden by the allowlist ({len(hidden)})</h2><table><tr><th>Severity</th><th>Finding</th>"
                   f"<th>Summary</th><th>Reason</th></tr>{rows}</table>")
    out.append("<h2>What could be checked</h2><table><tr><th>Detection</th><th>Needs event</th>"
               f"<th>Events found</th><th>Status</th></tr>{rows}</table>"
               "<p class='muted'>Rule-based triage. An analyst should confirm every finding.</p>"
               "</body></html>")
    return "".join(out)


def _safe_cell(value):
    # Stops spreadsheet apps running a log value that starts like a formula.
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def findings_csv(findings, fmt, notes=None):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["Severity", "Finding", "MITRE ID", "Technique", "Tactic", "Computer",
                     "User", "Source", "First seen", "Last seen", "Events", "Summary", "Analyst decision", "Reasoning"])
    for f in findings:
        mark = case_notes.decision(notes, f) if notes else {"decision": "", "note": ""}
        writer.writerow([_safe_cell(v) for v in (
            f.severity, f.title, f.technique, f.technique_name, f.tactic, f.host, f.user,
            f.source, fmt(f.first), fmt(f.last), len(f.events), f.what, mark["decision"], mark["note"])])
    return buffer.getvalue()

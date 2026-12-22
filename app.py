"""EventScope web interface. Run with: streamlit run app.py"""
import hashlib
from collections import Counter
from datetime import datetime, timedelta, timezone

import altair as alt
import pandas as pd
import streamlit as st

from eventscope import allowlist, custom_rules, detections, notes, proctree, report, sessions, timeline, ui
from eventscope.detections_advanced import MAPPED
from eventscope.demo import demo_events
from eventscope.knowledge import channel_family, event_name, summarize
from eventscope.parser import NotAnEvtxFile, ParseResult, merge, parse_evtx

ZONES = {"UTC": timezone.utc, "IST": timezone(timedelta(hours=5, minutes=30))}
MAX_ROWS = 5000

st.set_page_config(page_title="EventScope", page_icon="🛡️", layout="wide")
st.html(ui.CSS)


@st.cache_data(show_spinner="Reading events...", max_entries=2, ttl=1800)
def load(content):
    return parse_evtx(content)


# ---------- sidebar: evidence and settings ----------
with st.sidebar:
    ui.brand()
    ui.label("Evidence")
    uploads = st.file_uploader("Windows event logs", type="evtx", accept_multiple_files=True,
                               label_visibility="collapsed")
    sample = st.checkbox("Use the built-in sample", value=True, disabled=bool(uploads),
                         help="A made-up attack on one PC. Ignored when you upload a file.")
    if st.button("Run analysis", type="primary", disabled=not (uploads or sample)):
        files = [(u.name, u.getvalue()) for u in uploads]
        digest = hashlib.sha256(b"".join(c for _, c in files) or b"demo").hexdigest()
        st.session_state.case = {"files": files, "id": "ES-" + digest[:10].upper(),
                                 "time": datetime.now(timezone.utc)}
    ui.label("Display")
    zone_name = st.radio("Time zone", list(ZONES), horizontal=True, label_visibility="collapsed")
    with st.expander("Detection tuning"):
        d = detections.Settings()
        settings = detections.Settings(
            st.slider("Brute force: failures on one account", 3, 50, d.brute_force_failures),
            st.slider("Spraying: accounts tried", 3, 30, d.spray_accounts),
            st.slider("Failures before a success is suspicious", 3, 30, d.success_after_failures),
            st.slider("Time window (minutes)", 1, 60, d.window_minutes))
        st.caption("Lower values catch more but create more false positives.")


def fmt(moment):
    return moment.astimezone(ZONES[zone_name]).strftime("%Y-%m-%d %H:%M:%S")


def finish_sidebar(counts):
    with st.sidebar:
        ui.log_sources(counts)
        ui.sidebar_footer()


case = st.session_state.get("case")
if not case:
    ui.header()
    ui.landing()
    finish_sidebar({})
    st.stop()

# ---------- analysis ----------
header = st.empty()                      # filled in once the case notes are known
if uploads and [u.name for u in uploads] != [n for n, _ in case["files"]]:
    st.info("The uploaded files changed. Select Run analysis to update these results.")

results, names = [], []
if case["files"]:
    for name, content in case["files"]:
        try:
            results.append(load(content))
            names.append(name)
        except NotAnEvtxFile as error:
            ui.show(f"<div class='card' style='border-color:#f43f5e'><b>{ui.esc(name)}</b>: {ui.esc(error)}</div>")
else:
    results, names = [ParseResult(demo_events())], ["Built-in sample (made-up data)"]

events = merge(results)
counts = Counter(channel_family(e) for e in events)
finish_sidebar(counts)
if bad := sum(r.bad_records for r in results):
    st.warning(f"{bad:,} damaged records were skipped.")
if dropped := sum(r.dropped for r in results):
    st.warning(f"The log is very large, so the oldest {dropped:,} events were left out.")
if not events:
    st.info("No events to analyze. If the file came from Event Viewer, export it again as .evtx.")
    st.stop()

findings, hidden = allowlist.split(custom_rules.add_findings(detections.run_all(events, settings), events))
rows = timeline.build(findings)
checks = detections.coverage(events) + custom_rules.coverage(events)
verdict = detections.verdict(findings)

case_notes = notes.current(case["id"])
ui.verdict_card(verdict, findings)
if hidden:
    st.warning(f"{len(hidden)} finding(s) are hidden by your allowlist and not counted here. See the Tuning tab.")
ui.fact_cards(events, findings, counts, f"{fmt(events[0].time)[:16]} to {fmt(events[-1].time)[:16]} {zone_name}")
ui.stage_cards(findings)

(tab_findings, tab_time, tab_sessions, tab_tree, tab_map, tab_events, tab_notes, tab_tuning, tab_checks,
 tab_report) = st.tabs(["Findings", "Timeline", "Sessions", "Process tree", "ATT&CK map", "All events",
                        "Case notes", "Tuning", "Coverage", "Report"])

with tab_findings:
    if not findings:
        st.write("No findings. The **Coverage** tab shows which detections had no data to check.")
    else:
        main, side = st.columns([2.3, 1])
        with main:
            levels = [s for s in reversed(detections.SEVERITIES) if any(f.severity == s for f in findings)]
            shown = st.pills("Severity", levels, default=levels, selection_mode="multi",
                             label_visibility="collapsed")
            visible = [f for f in findings if f.severity in shown]
            if len(visible) > 100:
                st.caption(f"First 100 of {len(visible):,} shown. The CSV has all of them.")
            ui.show("".join(ui.finding_card(f, fmt(f.first), fmt(f.last)) for f in visible[:100])
                    or "<p class='dim'>Select a severity to see its findings.</p>")
        with side:
            ui.mitre_card(findings)
            ui.pivot_card(findings)

with tab_time:
    if rows:
        local = lambda t: t.astimezone(ZONES[zone_name]).replace(tzinfo=None)
        chart = pd.DataFrame([{"Time": local(f.first), "End": local(f.last), "Finding": f.title,
                               "Severity": f.severity, "Computer": f.host} for f in findings[:500]])
        order = list(dict.fromkeys(f.title for f in sorted(findings, key=lambda f: f.first)))
        same_day = events[-1].time - events[0].time < timedelta(days=1)
        axis = {"labelOverlap": True, "gridColor": "#142033", "labelColor": "#7c8ba3", "titleColor": "#7c8ba3"}
        base = alt.Chart(chart).encode(
            x=alt.X("Time:T", title=f"Time ({zone_name})",
                    axis=alt.Axis(format="%H:%M", **axis) if same_day else alt.Axis(**axis)),
            y=alt.Y("Finding:N", sort=order, title=None,
                    axis=alt.Axis(labelLimit=320, labelColor="#cbd5e1", domain=False, ticks=False)),
            color=alt.Color("Severity:N", scale=alt.Scale(domain=list(ui.COLORS), range=list(ui.COLORS.values())),
                            legend=None),
            tooltip=["Finding", "Severity", "Computer", alt.Tooltip("Time:T", format="%Y-%m-%d %H:%M:%S")])
        st.altair_chart((base.mark_rule(strokeWidth=4).encode(x2="End:T") + base.mark_circle(size=130, opacity=1))
                        .configure_view(stroke=None).configure(background="transparent"), width="stretch")
        ui.label("Attack sequence")
        ui.attack_timeline(rows[:200], fmt)
        if len(rows) > 200:
            st.caption(f"First 200 of {len(rows):,} steps shown.")
    else:
        st.write("Nothing to show because there are no findings.")

with tab_sessions:
    st.write("Every logon gets a Logon ID. Choose a session to see what that user did from logon to logoff.")
    logons = sessions.build(events, findings)
    a, b = st.columns([1, 2], vertical_alignment="bottom")
    quiet = a.toggle("Show sessions with no activity", False)
    find = b.text_input("Find a user, source, computer or Logon ID").lower()
    logons = [s for s in logons if (quiet or s.actions or s.findings) and (
        not find or find in f"{s.user} {s.source} {s.host} {s.logon_id:#x}".lower())]
    if not logons:
        st.info("No sessions to show. This needs Security events with a Logon ID, or Sysmon event 1.")
    else:
        st.caption(f"{len(logons):,} sessions, most serious first" + (f". First {MAX_ROWS:,} shown."
                   if len(logons) > MAX_ROWS else "."))
        chosen = st.dataframe(pd.DataFrame([{
            "Severity": s.severity or "None", "User": s.user, "Logon ID": f"{s.logon_id:#x}", "Type": s.kind,
            "Source": s.source, "Admin": "Yes" if s.admin else "", "Started": fmt(s.start), "Actions": len(s.actions),
            "Computer": s.host} for s in logons[:MAX_ROWS]]), hide_index=True, width="stretch", height=230,
            on_select="rerun", selection_mode="single-row", key=f"sessions_{case['id']}")
        index = chosen.selection.rows[0] if chosen.selection.rows else 0
        session = logons[min(index, len(logons) - 1)]
        ui.session_card(session, fmt)
        worst = {id(e): f.severity for f in reversed(session.findings) for e in f.events}
        steps = timeline.rows_for([(e, worst.get(id(e), "Low")) for e in session.events])
        ui.attack_timeline(steps[:200], fmt)
        if len(steps) > 200:
            st.caption(f"First 200 of {len(steps):,} steps shown.")
        st.caption("System log events, such as 7045, have no Logon ID, so match those by time.")

with tab_tree:
    trees = proctree.build(events, findings)
    if not trees:
        st.info("No process events in these logs. This needs event 4688 (off by default in Windows) or Sysmon event 1.")
    else:
        st.write("Which program started which. A normal program starting an unusual one is often the first sign of an attack.")
        any_flagged = any(n.findings for n in proctree.walk(trees))
        a, b = st.columns([1, 2], vertical_alignment="bottom")
        only = a.toggle("Only trees with findings", any_flagged, disabled=not any_flagged)
        find = b.text_input("Find a program, command, user or PID")
        visible_trees = proctree.mark(trees, find, only and any_flagged)
        left_out = ui.process_tree(visible_trees, fmt)
        if not visible_trees:
            st.write("Nothing matches.")
        if left_out:
            st.caption(f"{left_out:,} more processes did not fit. Use the search box to narrow this down.")

with tab_map:
    ui.attack_map(findings, MAPPED)

with tab_events:
    left, right = st.columns([1, 2])
    ids = left.multiselect("Event ID", sorted({e.event_id for e in events}))
    query = right.text_input("Search users, IPs, commands or any field").lower()
    match = [e for e in events if (not ids or e.event_id in ids) and (
        not query or query in f"{e.computer} {' '.join(map(str, e.data.values()))}".lower())]
    st.caption(f"{len(match):,} events" + (f", first {MAX_ROWS:,} shown" if len(match) > MAX_ROWS else "")
               + ". Select a row to see every field.")
    picked = st.dataframe(pd.DataFrame([{
        "Time": fmt(e.time), "ID": e.event_id, "Event": event_name(e), "Detail": summarize(e)[:300],
        "Log": channel_family(e), "Computer": e.computer} for e in match[:MAX_ROWS]]),
        hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row")
    if picked.selection.rows and picked.selection.rows[0] < len(match):
        e = match[picked.selection.rows[0]]
        st.dataframe(pd.DataFrame([(k, str(v)) for k, v in e.data.items()], columns=["Field", "Value"]),
                     hide_index=True, width="stretch")

with tab_notes:
    notes.show_tab(case_notes, findings, allowlist.fill_form)

with tab_tuning:
    part_rules, part_allow = st.tabs(["Custom rules", "Allowlist"])
    with part_rules:
        custom_rules.show_tab(events)
    with part_allow:
        allowlist.show_tab(findings, hidden)

with header.container():
    ui.header(case["id"], f"{fmt(case['time'])[:16]} {zone_name}", case_notes["conclusion"])

with tab_checks:
    st.write("A detection can only work if Windows recorded the events it needs. "
             "**No events found does not mean nothing happened.** The audit setting may be off, "
             "or that log was not uploaded.")
    st.dataframe(pd.DataFrame(checks), hide_index=True, width="stretch")

with tab_report:
    st.write("The HTML report opens in any browser. Use Print, then Save as PDF, for a PDF copy.")
    html = report.html_report(verdict, findings, rows, checks, names, len(events), fmt, zone_name,
                              case_notes, hidden)
    a, b, _ = st.columns([1.2, 1.2, 1.6])
    a.download_button("Download report", html, f"{case['id']}_report.html", "text/html",
                      type="primary", width="stretch")
    b.download_button("Download findings (CSV)", report.findings_csv(findings, fmt, case_notes),
                      f"{case['id']}_findings.csv", "text/csv", width="stretch")

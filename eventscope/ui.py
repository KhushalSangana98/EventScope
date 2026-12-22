"""The console look: styles and HTML building blocks.

Every value that comes from a log goes through esc(), because an attacker can
control log contents.
"""
import base64
import math
from html import escape

import streamlit as st

from . import attack, proctree

COLORS = {"Critical": "#f43f5e", "High": "#f97316", "Medium": "#eab308", "Low": "#64748b"}
VERDICTS = {  # label: (colour, recommended action)
    "Likely malicious": ("#f43f5e", "Escalate to L2"),
    "Suspicious": ("#f97316", "Investigate"),
    "Needs review": ("#eab308", "Review"),
    "No attack pattern found": ("#22c55e", "No escalation from rules"),
}
STAGES = [
    ("Credentials", ("Credential Access",)),
    ("Access", ("Initial Access", "Lateral Movement")),
    ("Execution", ("Execution", "Discovery", "Command and Control")),
    ("Persistence", ("Persistence", "Privilege Escalation")),
    ("Evasion & impact", ("Defense Impairment", "Stealth", "Collection", "Exfiltration", "Impact")),
]

CSS = """<style>
:root{--card:#0d1524;--line:#1e2b41;--dim:#7c8ba3;--ink:#e2e8f0;--cyan:#22d3ee;--red:#f43f5e;
--mono:'JetBrains Mono','Source Code Pro',Consolas,monospace}
.stApp{background:radial-gradient(900px 420px at 85% -8%,#0b2a3366,transparent 70%),#05090f}
header[data-testid=stHeader]{background:transparent}
.stMainBlockContainer{max-width:1280px;padding-top:3.7rem}
section[data-testid=stSidebar]{border-right:1px solid var(--line)}
[data-testid=stSidebarHeader]{position:absolute;top:0;right:0;z-index:5;margin:0}
[data-testid=stSidebarContent]{display:flex;flex-direction:column}
[data-testid=stSidebarUserContent]{flex:1 0 auto;display:flex;flex-direction:column;padding-top:1.1rem;padding-bottom:1rem}
[data-testid=stSidebarUserContent]>div,[data-testid=stSidebarUserContent]>div>[data-testid=stVerticalBlock]{flex:1 0 auto;display:flex;flex-direction:column}
[data-testid=stSidebarUserContent] [data-testid=stElementContainer]:has(.dev){margin-top:auto}
[data-testid=stSidebarContent]{display:flex;flex-direction:column}
[data-testid=stSidebarHeader]{height:2.2rem;min-height:0;padding:.5rem 1rem 0;margin:0}
[data-testid=stSidebarUserContent]{flex:1;display:flex;flex-direction:column;padding-top:1.3rem;padding-bottom:1.1rem}
[data-testid=stSidebarUserContent]>div,[data-testid=stSidebarUserContent]>div>[data-testid=stVerticalBlock]{flex:1;display:flex;flex-direction:column}
[data-testid=stSidebar] [data-testid=stElementContainer]:has(.dev){margin-top:auto}
[data-testid=stFileUploaderDropzone]{background:var(--card);border:1px dashed #33445f}
button[kind=primary]{background:var(--cyan);border-color:var(--cyan);color:#04222a!important}
button[kind=primary] p{font-family:var(--mono);font-weight:700;letter-spacing:.1em;text-transform:uppercase;font-size:.86rem}
button[kind=primary]:hover{background:#67e8f9;border-color:#67e8f9}
.stTabs [data-baseweb=tab-list]{gap:1.3rem}
.es{font-size:1rem;line-height:1.5;color:var(--ink)}
.es *{box-sizing:border-box}
.es .lab{font:500 .74rem/1.4 var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--dim)}
.es .mono{font-family:var(--mono)}
.es .dim{color:var(--dim)}
.es .card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 20px}
.es .pill{display:inline-block;font:500 .74rem/1.3 var(--mono);letter-spacing:.06em;text-transform:uppercase;
padding:4px 10px;border-radius:7px;border:1px solid #2b3c57;background:#13203a;color:#b9c7dc;text-decoration:none;white-space:nowrap}
.es .pill.tech{border-color:#17798a;background:#0b2a36;color:#7be3f3}
.es a.pill.tech:hover{background:#0f3d4d}
.es .pill.sev{border-color:color-mix(in srgb,var(--c) 65%,transparent);background:color-mix(in srgb,var(--c) 18%,transparent);
color:color-mix(in srgb,var(--c) 60%,white)}
.es .head{display:flex;align-items:center;gap:16px;padding:20px 22px;flex-wrap:wrap}
.es .logo{width:48px;height:48px;border-radius:11px;border:1px solid #17798a;background:#0b2a36;display:grid;place-items:center;flex:none}
.es .head h1{font-size:1.45rem;font-weight:600;margin:0;padding:0;line-height:1.25;color:#fff}
.es .case{margin-left:auto;text-align:right;font:400 .86rem/1.75 var(--mono);color:var(--dim)}
.es .case b{color:var(--cyan)}
.es .verdict{display:grid;grid-template-columns:230px 1fr;gap:26px;align-items:center;padding:24px 28px;
border-color:color-mix(in srgb,var(--c) 60%,transparent);
background:linear-gradient(100deg,color-mix(in srgb,var(--c) 17%,#0a0f1a),#0a0f1a 85%)}
.es .word{font:700 2.15rem/1.15 var(--mono);letter-spacing:.06em;text-transform:uppercase;color:var(--c);margin:6px 0 12px}
.es .gauge{position:relative;width:220px}.es .gauge img{display:block}
.es .gauge>div{position:absolute;inset:auto 0 -14px;text-align:center}
.es .gauge b{display:block;font:600 2.3rem/1.1 var(--mono);color:#fff}
.es .verdict p{margin:10px 0 0}
.es .facts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px}
.es .facts .val{font:500 1.15rem/1.35 var(--mono);color:#fff;margin:10px 0 4px;overflow-wrap:anywhere}
.es .facts .pills{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
.es .facts .pill{font-size:.68rem;padding:3px 8px}
.es .stages{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.es .stages .card{padding:13px 14px;border-radius:11px}
.es .bar{height:3px;border-radius:3px;background:var(--c);margin-top:12px}
.es .find{display:grid;grid-template-columns:112px minmax(0,1fr) auto;gap:16px;border-left:4px solid var(--c);margin-bottom:12px}
.es .find .tags{display:flex;flex-direction:column;align-items:flex-start;gap:9px}
.es .find h3{font-size:1.03rem;font-weight:600;margin:0;padding:0;color:#fff}
.es .ev{font:400 .83rem/1.55 var(--mono);color:#a5f3fc;background:#04101a;border:1px solid var(--line);border-radius:8px;
padding:8px 12px;margin-top:9px;white-space:pre-wrap;overflow-wrap:anywhere;max-height:230px;overflow-y:auto}
.es .num{text-align:right;font:500 1rem/1.4 var(--mono);color:#fff;white-space:nowrap}
.es .num small{display:block;color:var(--dim);font-size:.75rem;font-weight:400}
.es details{margin-top:12px;border-top:1px solid var(--line);padding-top:9px}
.es summary{cursor:pointer;color:var(--cyan);font:500 .78rem/1.5 var(--mono);letter-spacing:.06em}
.es details p{margin:9px 0 0}.es details ul{margin:4px 0 0;padding-left:20px}
.es .side{margin-bottom:14px}.es .side .row{margin-top:11px;font-size:.93rem;overflow-wrap:anywhere}
.es .side .row .pill{margin-right:6px}
.es .tl{position:relative;padding:4px 0 0 24px}
.es .tl:before{content:'';position:absolute;left:7px;top:14px;bottom:18px;width:2px;background:var(--line)}
.es .step{position:relative;display:grid;grid-template-columns:150px minmax(0,1fr) auto;gap:14px;padding:12px 16px;margin-bottom:9px}
.es .step:before{content:'';position:absolute;left:-22px;top:18px;width:12px;height:12px;border-radius:50%;
background:var(--c);box-shadow:0 0 0 4px #05090f,0 0 12px var(--c)}
.es .step .txt{font:400 .83rem/1.5 var(--mono);color:#9fb0c8;overflow-wrap:anywhere}
.es .tree{margin:0 0 12px;overflow-x:auto}
.es .node{position:relative;padding:7px 12px 7px 14px;margin:0 0 5px;border-left:2px solid var(--line);font-size:.92rem;min-width:420px}
.es .node.flag{border-left:3px solid var(--c);background:color-mix(in srgb,var(--c) 11%,transparent);border-radius:0 8px 8px 0}
.es .node b{color:#fff}.es .node .txt{font:400 .8rem/1.5 var(--mono);color:#9fb0c8;overflow-wrap:anywhere}
.es .node .pill{font-size:.66rem;padding:2px 7px;margin-left:4px;white-space:normal}
.es .status{display:flex;justify-content:space-between;font:400 .85rem/1.95 var(--mono)}
.es .on{color:#22c55e}.es .off{color:#5d6b82}
.es .steps{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px}
.es .dev{display:flex;align-items:center;gap:12px;border-top:1px solid var(--line);padding-top:16px;margin-top:10px}
.es .map{columns:4 220px;column-gap:12px;margin-top:14px}.es .map .card{break-inside:avoid;margin-bottom:12px}
.es .cell{display:block;text-decoration:none;color:#93a4bd;border:1px solid var(--line);border-left:3px solid #17798a;border-radius:7px;padding:7px 10px;margin-top:8px;font-size:.85rem;line-height:1.35}
.es .cell b{font:500 .76rem/1.5 var(--mono);color:#7be3f3;display:flex;justify-content:space-between}
.es .cell.hit{border-color:var(--c);background:color-mix(in srgb,var(--c) 15%,transparent);color:#fff}
.es .cell.hit b{color:color-mix(in srgb,var(--c) 60%,white)}
.es .ava{width:38px;height:38px;border-radius:50%;border:1px solid #17798a;background:#0b2a36;color:var(--cyan);
display:grid;place-items:center;font:500 .85rem var(--mono)}
.es summary:focus-visible,.es a:focus-visible{outline:2px solid var(--cyan);outline-offset:3px}
@media(max-width:900px){.es .facts{grid-template-columns:repeat(2,minmax(0,1fr))}.es .steps,.es .verdict{grid-template-columns:1fr}
.es .find,.es .step{grid-template-columns:1fr}.es .find .tags{flex-direction:row}.es .num{text-align:left}
.es .case{margin-left:0;text-align:left}.es .word{font-size:1.6rem}}
</style>"""

def picture(svg, alt="", width=26):
    """Streamlit removes inline SVG, so drawings are embedded as images."""
    data = base64.b64encode(svg.encode()).decode()
    return f"<img alt='{alt}' width='{width}' src='data:image/svg+xml;base64,{data}'>"


LOGO = picture("""<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='#22d3ee'
stroke-width='1.7' stroke-linecap='round' stroke-linejoin='round'><rect x='3' y='4' width='18' height='16' rx='2.5'/>
<path d='M3 8.5h18'/><path d='M6 14.5h3l1.6-3 2.6 5.4 1.6-2.4H18'/></svg>""")


def esc(value):
    return escape(str(value), quote=True)


def show(html):
    st.html(f"<div class='es'>{html}</div>")


def label(text):
    show(f"<div class='lab'>{esc(text)}</div>")


def risk_score(findings):
    """0 to 100. The worst finding sets the band; other kinds of finding add to it."""
    bands = {"Critical": (80, 100), "High": (50, 79), "Medium": (25, 49), "Low": (5, 19)}
    extra = {"Critical": 10, "High": 5, "Medium": 2, "Low": 0}
    kinds = {}
    for f in findings:                       # sorted worst first
        kinds.setdefault(f.title, f.severity)
    if not kinds:
        return 0
    worst, *others = kinds.values()
    low, high = bands[worst]
    return min(high, low + sum(extra[s] for s in others))


def header(case="", when="", conclusion="Open"):
    side = (f"<div class='case'>CASE <b>{esc(case)}</b><br>{esc(when)} &middot; MODE OFFLINE"
            + (f"<br>ANALYST: <b>{esc(conclusion.upper())}</b>" if conclusion != "Open" else "") + "</div>" if case
            else "<div class='case'>NO CASE OPEN<br>MODE OFFLINE</div>")
    show(f"<div class='card head'><div class='logo'>{LOGO}</div><div><h1>EventScope</h1>"
         f"<div class='lab'>SOC // Windows event triage console</div></div>{side}</div>")


def gauge(score, color):
    length = math.pi * 76
    arc = "<path d='M24 90A76 76 0 0 1 176 90' fill='none' stroke-width='13' stroke-linecap='round' stroke='{}' {}/>"
    fill = arc.format(color, f"stroke-dasharray='{length * score / 100:.1f} 400'") if score else ""
    svg = f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 200 100'>{arc.format('#1b2740', '')}{fill}</svg>"
    return (f"<div class='gauge'>{picture(svg, f'Risk {score} out of 100', 220)}"
            f"<div><b>{score}</b><span class='lab'>Risk / 100</span></div></div>")


def verdict_card(verdict, findings):
    name, reason = verdict
    color, action = VERDICTS[name]
    tactics = len({f.tactic for f in findings})
    kinds = list(dict.fromkeys(f.title for f in findings if f.severity != "Low"))
    reasons = f" Key findings: {'; '.join(kinds[:4])}." if kinds else ""
    seen = f"<span class='pill'>{tactics} attack tactic{'s' if tactics != 1 else ''} seen</span> " if tactics else ""
    show(f"<div class='card verdict' style='--c:{color}'><div>{gauge(risk_score(findings), color)}</div>"
         f"<div><div class='lab'>Verdict</div><div class='word'>{esc(name)}</div>{seen}"
         f"<span class='pill sev'>{esc(action)}</span><p>{esc(reason + reasons)}</p></div></div>")


def fact_cards(events, findings, counts, span):
    logs = "".join(f"<span class='pill{' tech' if counts.get(n) else ''}'>{n} {'ok' if counts.get(n) else 'none'}</span>"
                   for n in ("Security", "System", "PowerShell", "Sysmon", "Defender"))
    serious = [f for f in findings if f.severity != "Low"] or findings
    tally = lambda values: sorted(set(v for v in values if v), key=list(values).count, reverse=True)
    hosts = tally([f.host for f in serious]) or tally([e.computer for e in events[:2000]])
    sources = tally([f.source for f in serious])
    more = lambda items, text: f"+{len(items) - 1} more" if len(items) > 1 else text
    cards = [
        ("Main host", hosts[0], more(hosts, "only host involved")),
        ("Attack source", sources[0] if sources else "Not recorded",
         more(sources, "seen in the findings") if sources else "no source in the findings"),
        ("Events analyzed", f"{len(events):,}", span),
    ]
    show("<div class='facts'><div class='card'><div class='lab'>Log coverage</div>"
         f"<div class='pills'>{logs}</div></div>" + "".join(
             f"<div class='card'><div class='lab'>{a}</div><div class='val'>{esc(b)}</div>"
             f"<div class='dim' style='font-size:.85rem'>{esc(c)}</div></div>" for a, b, c in cards) + "</div>")


def stage_cards(findings):
    known = {t for _, tactics in STAGES for t in tactics}
    stages = STAGES + ([("Custom", None)] if any(f.tactic not in known for f in findings) else [])
    html = ""
    for i, (name, tactics) in enumerate(stages, 1):
        hits = [f for f in findings if (f.tactic not in known if tactics is None else f.tactic in tactics)]
        color = COLORS[hits[0].severity] if hits else "#223048"
        text = (f"{len(hits)} finding{'s' if len(hits) > 1 else ''} &middot; {hits[0].severity.lower()}" if hits
                else "<span class='dim'>nothing found</span>")
        html += (f"<div class='card' style='--c:{color}'><div class='lab' style='letter-spacing:.09em'>{i:02} {esc(name)}</div>"
                 f"<div style='margin-top:3px'>{text}</div><div class='bar'></div></div>")
    show(f"<div class='stages'>{html}</div>")


def finding_card(f, first, last):
    evidence = "".join(f"<div class='ev'>{esc(d)}</div>" for d in f.details)
    steps = "".join(f"<li>{esc(a)}</li>" for a in f.actions)
    n = len(f.events)
    return (f"<div class='card find' style='--c:{COLORS[f.severity]}'><div class='tags'>"
            f"<span class='pill sev'>{f.severity}</span><a class='pill tech' target='_blank' rel='noopener' "
            f"href='{esc(f.mitre_url)}'>{esc(f.technique)}</a></div><div><h3>{esc(f.title)}</h3>"
            f"<div class='dim'>{esc(f.what)}</div>{evidence}<details><summary>Analyst guidance</summary>"
            f"<p><b>Why it matters:</b> {esc(f.why)}</p><p><b>Could be normal if:</b> {esc(f.benign)}</p>"
            f"<p><b>Next steps</b></p><ul>{steps}</ul><p class='dim mono' style='font-size:.8rem'>"
            f"{esc(f.host)} &middot; {first} to {last}</p></details></div>"
            f"<div class='num'>&times;{n:,}<small>{'event' if n == 1 else 'events'}</small><small>{first[11:]}</small></div></div>")


def mitre_card(findings):
    names = {}
    for f in findings:
        names.setdefault(f.technique, (f.technique_name, f.mitre_url))
    rows = "".join(f"<div class='row'><a class='pill tech' target='_blank' rel='noopener' href='{esc(url)}'>{esc(t)}</a>"
                   f"{esc(name)}</div>" for t, (name, url) in names.items())
    show(f"<div class='card side'><div class='lab'>MITRE ATT&amp;CK</div>{rows}</div>")


def attack_map(findings, mapped):
    """Every technique the rules cover, by tactic, with the ones found lit up."""
    seen, cells = {}, {}
    for f in findings:                       # sorted worst first
        seen.setdefault((f.technique, f.tactic), []).append(f)
    for technique, tactic in sorted({*mapped.items(), *seen}):
        hits = seen.get((technique, tactic), [])
        style = f" hit' style='--c:{COLORS[hits[0].severity]}" if hits else ""
        count = f"<span>{len(hits)} found</span>" if hits else ""
        url = "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"
        cells.setdefault(tactic, []).append(
            f"<a class='cell{style}' target='_blank' rel='noopener' href='{esc(url)}'><b>{esc(technique)}{count}</b>"
            f"{esc(attack.name(technique) or 'Custom technique')}</a>")
    order = [t for t in attack.TACTICS if t in cells] + [t for t in cells if t not in attack.TACTICS]
    show(f"<div>{len({t for t, _ in seen})} of {len(set(mapped) | {t for t, _ in seen})} covered techniques found in these "
         f"logs. <span class='dim'>MITRE ATT&amp;CK v{attack.VERSION}. Covered means at least one rule exists, not that "
         "every form of the technique is caught.</span></div><div class='map'>" + "".join(
             f"<div class='card' style='padding:14px'><div class='lab' style='letter-spacing:.09em'>{esc(t)}</div>"
             f"{''.join(cells[t])}</div>" for t in order) + "</div>")


def pivot_card(findings):
    """Values worth searching for in the SIEM."""
    groups = [("Source", [f.source for f in findings]),
              ("Account", [f.user for f in findings if ", " not in f.user]),
              ("Host", [f.host for f in findings])]
    rows = "".join(f"<div class='row'><span class='pill'>{kind}</span><span class='mono' style='font-size:.85rem'>{esc(v)}</span></div>"
                   for kind, values in groups for v in list(dict.fromkeys(filter(None, values)))[:6])
    show(f"<div class='card side'><div class='lab'>Pivot on</div>{rows}</div>")


def attack_timeline(rows, fmt):
    html = ""
    for r in rows:
        end = f"<br><span class='dim'>to {fmt(r['end'])[11:]}</span>" if r["count"] > 1 else ""
        times = f"&times;{r['count']:,}" if r["count"] > 1 else ""
        html += (f"<div class='card step' style='--c:{COLORS[r['severity']]}'><div class='mono' style='font-size:.83rem'>"
                 f"{fmt(r['start'])}{end}</div><div><span class='pill tech'>{r['event_id']}</span> <b>{esc(r['name'])}</b>"
                 f"<div class='txt'>{esc(r['summary'][:300])}</div></div><div class='num'>{times}"
                 f"<small>{esc(r['computer'])}</small></div></div>")
    show(f"<div class='tl'>{html}</div>")


def session_card(s, fmt):
    color = COLORS.get(s.severity, "#17798a")
    end = f"Logged off {fmt(s.logoff.time)}" if s.logoff else f"Last seen {fmt(s.end)}, no logoff recorded"
    pills = (f"<span class='pill'>{esc(s.kind)}</span> "
             + (f"<span class='pill'>From {esc(s.source)}</span> " if s.source else "")
             + ("<span class='pill sev' style='--c:#eab308'>Admin rights</span> " if s.admin else "")
             + (f"<span class='pill'>Linked to {s.linked:#x}</span>" if s.linked else ""))
    show(f"<div class='card' style='--c:{color};border-left:4px solid {color}'><div class='lab'>Logon ID {s.logon_id:#x}</div>"
         f"<div style='font-size:1.25rem;font-weight:600;color:#fff;margin:4px 0 8px'>{esc(s.user or 'Unknown user')} on {esc(s.host)}</div>"
         f"{pills}<div class='dim' style='margin-top:9px'>Started {fmt(s.start)}. {end}. {len(s.actions):,} action(s), "
         f"{len(s.findings)} finding(s).</div></div>")


def process_tree(roots, fmt, limit=400):
    """Draw the marked nodes. Returns how many matching nodes did not fit."""
    drawn = left_out = 0
    for root in roots:
        html, stack = "", [(root, 0)]
        while stack:
            node, depth = stack.pop()
            if drawn >= limit:
                left_out += 1 + sum(n.show for n in proctree.walk(node.children))
                continue
            drawn += 1
            hidden = sum(not c.show for c in node.children)
            tags = "".join(f"<span class='pill sev'>{esc(t)}</span>" for t in dict.fromkeys(f.title for f in node.findings))
            info = (f"{fmt(node.event.time)[11:]} &middot; {esc(node.user or 'unknown user')} &middot; PID {node.pid}"
                    if node.event else f"PID {node.pid} &middot; start not in these logs")
            command = node.command if len(node.command) <= 400 else node.command[:400] + " ..."
            html += (f"<div class='node{' flag' if node.findings else ''}' style='margin-left:{min(depth, 14) * 26}px;"
                     f"--c:{COLORS.get(node.severity, '#64748b')}'><b>{esc(node.name)}</b>{tags} "
                     f"<span class='dim mono' style='font-size:.78rem'>{info}</span>"
                     + (f"<div class='txt'>{esc(command)}</div>" if command else "")
                     + (f"<div class='dim' style='font-size:.8rem'>{hidden} other process(es) not shown</div>" if hidden else "")
                     + "</div>")
            stack.extend((c, depth + 1) for c in reversed(node.children) if c.show)
        if html:
            show(f"<div class='card tree'><div class='lab' style='margin-bottom:10px'>{esc(root.host)}</div>{html}</div>")
    return left_out


def brand():
    show("<div style='display:flex;gap:9px;align-items:center;font-size:1.15rem;font-weight:600;color:#fff'>"
         f"{LOGO} EventScope</div><div class='lab'>Windows log analysis</div>")


def log_sources(counts):
    rows = "".join(
        f"<div class='status'><span>{n}</span>" + (f"<span class='on'>&#9679; {counts[n]:,}</span>" if counts.get(n)
                                                   else "<span class='off'>&#9675; no data</span>") + "</div>"
        for n in ("Security", "System", "PowerShell", "Sysmon", "Defender"))
    show(f"<div class='lab' style='margin-top:8px'>Log sources</div>{rows}")


def sidebar_footer():
    show("<div class='lab'>Safety</div><p class='dim' style='font-size:.88rem;margin:6px 0 0'>Logs are read in memory and "
         "not saved. Nothing in them is executed. Never upload company logs to a public copy.</p>")
    show("<div class='dev'><div class='ava'>KS</div><div><div class='lab'>Developed by</div>"
         "<div style='font-weight:600;color:#fff'>Khushal Sangana</div></div></div>")


def landing():
    steps = [("01 Collect", "Export a log from your own PC, in PowerShell opened as administrator:",
              "wevtutil epl Security $env:USERPROFILE\\Desktop\\Security.evtx"),
             ("02 Analyze", "Upload the .evtx file in the sidebar, or keep the built-in sample, then select Run analysis.", ""),
             ("03 Decide", "Read the verdict, follow the attack timeline, and download the report for your ticket.", "")]
    cards = "".join(f"<div class='card'><div class='lab' style='color:var(--cyan)'>{a}</div><p style='margin:9px 0 0'>{b}</p>"
                    + (f"<div class='ev'>{esc(c)}</div>" if c else "") + "</div>" for a, b, c in steps)
    rules = ["Brute force", "Password spraying", "Logon after failures", "Internet RDP", "New accounts", "Admin group changes",
             "Services", "Scheduled tasks", "Suspicious processes", "PowerShell scripts", "Log clearing", "Defender alerts",
             "Kerberoasting", "DCSync", "Pass the hash", "LSASS access", "Process injection", "UAC bypass", "Registry persistence"]
    show("<div class='card' style='margin-bottom:16px;padding:30px 26px;background:linear-gradient(100deg,#0b2a36,#0a0f1a 75%);border-color:#17798a'>"
         "<div class='lab'>Status</div><div class='word' style='--c:#22d3ee'>Awaiting evidence</div>"
         "<div>Turn raw Windows event logs into a verdict, an attack timeline and clear next steps.</div></div>"
         f"<div class='steps'>{cards}</div><div class='card' style='margin-top:16px'><div class='lab'>Detections ready</div>"
         f"<div style='display:flex;flex-wrap:wrap;gap:8px;margin-top:12px'>{''.join(f'<span class=pill>{r}</span>' for r in rules)}</div></div>")

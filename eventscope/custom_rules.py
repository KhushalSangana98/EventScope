"""Custom rules: made in the app, stored as plain JSON, no code needed."""
import json
import re
from datetime import timedelta
from pathlib import Path

import streamlit as st

from . import attack
from .detections import SEVERITIES, Finding, bursts, group, most_in_window
from .detections_advanced import MAPPED
from .knowledge import channel_family, summarize

RULES_FILE = Path(__file__).parent.parent / "custom_rules.json"
LOGS = ["Any", "Security", "System", "Sysmon", "PowerShell", "Defender"]
SPECIAL = {
    "Any field": lambda e: list(e.data.values()),
    "Acting user": lambda e: [e.subject],
    "Target user": lambda e: [e.target],
    "Source": lambda e: [e.source],
    "Computer": lambda e: [e.computer],
}
TESTS = {
    "contains": lambda a, b: b in a,
    "equals": lambda a, b: a == b,
    "starts with": lambda a, b: a.startswith(b),
    "ends with": lambda a, b: a.endswith(b),
}
OPERATORS = ["contains", "does not contain", "equals", "does not equal",
             "starts with", "does not start with", "ends with", "does not end with"]
GROUPS = {
    "Computer": lambda e: (e.computer,),
    "User": lambda e: (e.computer, (e.target or e.subject).lower()),
    "Source": lambda e: (e.computer, e.source),
}
def make(name, severity, technique, ids, log="Any", match="all", conditions=(),
         threshold=1, minutes=10, group_by="Computer", distinct=""):
    return {"name": name, "severity": severity, "technique": technique, "event_ids": list(ids),
            "log": log, "match": match, "conditions": [list(c) for c in conditions],
            "threshold": threshold, "minutes": minutes, "group_by": group_by,
            "distinct": distinct, "enabled": True}


BLANK = make("", "Medium", "T1078", [])
EXAMPLES = {r["name"]: r for r in (
    make("Account lockout", "Medium", "T1110", [4740], "Security", group_by="User"),
    make("Account discovery commands", "Medium", "T1087", [1, 4688], match="any", conditions=[
        ("CommandLine", "contains", "whoami"), ("CommandLine", "contains", "net group"),
        ("CommandLine", "contains", "net localgroup"), ("CommandLine", "contains", "nltest")]),
    make("One user from many sources", "High", "T1078", [4624], "Security", conditions=[
        ("LogonType", "equals", "3"), ("Target user", "does not end with", "$")],
        threshold=5, minutes=60, group_by="User", distinct="IpAddress"),
)}


def validate(raw):
    """Return a clean rule or raise ValueError. Rule files are not trusted."""
    try:
        r = {key: raw.get(key, default) for key, default in BLANK.items()}
        r["name"] = str(r["name"]).strip()
        r["technique"] = str(r["technique"]).strip().upper()
        for key in ("severity", "log", "match", "group_by"):
            r[key] = str(r[key])
        r["event_ids"] = sorted({int(i) for i in r["event_ids"]})
        r["conditions"] = [[str(p).strip() for p in c] for c in r["conditions"]]
        r["threshold"], r["minutes"] = int(r["threshold"]), int(r["minutes"])
        r["distinct"], r["enabled"] = str(r["distinct"] or ""), bool(r["enabled"])
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError("The rule has a missing or wrongly typed value.") from exc
    if not re.fullmatch(r"[\w ,.'()/&-]{3,80}", r["name"]):
        raise ValueError("Give the rule a name of 3 to 80 letters, numbers or simple punctuation.")
    if not re.fullmatch(r"T\d{4}(\.\d{3})?", r["technique"]):
        raise ValueError("The MITRE ID should look like T1110 or T1110.003.")
    if (r["severity"] not in SEVERITIES or r["log"] not in LOGS or r["group_by"] not in GROUPS
            or r["match"] not in ("all", "any")):
        raise ValueError("The rule has an unknown severity, log, grouping or match setting.")
    if any(len(c) != 3 or not c[0] or c[1] not in OPERATORS or not c[2] for c in r["conditions"]):
        raise ValueError("Every condition needs a field, a comparison and a value.")
    if not r["event_ids"] and not r["conditions"]:
        raise ValueError("Add at least one event ID or condition.")
    if not (1 <= r["threshold"] <= 10_000 and 1 <= r["minutes"] <= 1440):
        raise ValueError("The threshold must be 1 to 10,000 and the window 1 to 1,440 minutes.")
    return r


def condition_met(event, condition):
    name, operator, wanted = condition
    values = SPECIAL[name](event) if name in SPECIAL else [event.data.get(name)]
    negative = operator.startswith("does not ")
    if negative:
        operator = {"contain": "contains", "equal": "equals", "start with": "starts with",
                    "end with": "ends with"}[operator[9:]]
    hit = any(TESTS[operator](str(v).lower(), wanted.lower()) for v in values if v is not None)
    return hit != negative


def matching(rule, events):
    combine = all if rule["match"] == "all" else any
    return [e for e in events
            if (not rule["event_ids"] or e.event_id in rule["event_ids"])
            and (rule["log"] == "Any" or channel_family(e) == rule["log"])
            and (not rule["conditions"] or combine(condition_met(e, c) for c in rule["conditions"]))]


def run(rule, events):
    window = timedelta(minutes=rule["minutes"])
    distinct = rule["distinct"]
    hits = matching(rule, events)
    if distinct:
        hits = [e for e in hits if e.get(distinct)]
    name, tactics = attack.TECHNIQUES.get(rule["technique"], ("", ["custom rule"]))
    tactic = MAPPED.get(rule["technique"], tactics[0])
    findings = []
    for items in group(hits, GROUPS[rule["group_by"]]).values():
        for burst in (bursts(items, window) if rule["threshold"] > 1 else [items]):
            value = (lambda e: e.get(distinct).lower()) if distinct else None
            if rule["threshold"] > 1 and most_in_window(burst, window, value) < rule["threshold"]:
                continue
            e = burst[0]
            who = {"User": e.target or e.subject, "Source": e.source}.get(rule["group_by"], "")
            findings.append(Finding(
                "custom", rule["name"], rule["severity"], rule["technique"], name, tactic,
                e.computer, f"{len(burst)} event(s) matched" + (f" for {who}." if who else "."),
                "This matched a custom rule.", "Compare it with normal activity on this machine.",
                ["Review the matching events.", "Tune the rule if this activity is expected."],
                burst, e.target or e.subject, e.source,
                list(dict.fromkeys(summarize(x)[:300] for x in burst))[:5]))
    return findings


# ---------- used by app.py ----------

def saved():
    """Rules for this visitor. Starts from custom_rules.json if that file exists."""
    if "custom_rules" not in st.session_state:
        st.session_state.custom_rules = []
        if RULES_FILE.exists():
            try:
                st.session_state.custom_rules = read_file(RULES_FILE.read_bytes())
            except ValueError as error:
                st.warning(f"custom_rules.json was not loaded. {error}")
    return st.session_state.custom_rules


def read_file(content):
    try:
        data = json.loads(content.decode("utf-8-sig"))
    except ValueError as exc:
        raise ValueError("This is not a valid JSON file.") from exc
    if not isinstance(data, list) or len(data) > 200:
        raise ValueError("The file should be a list of up to 200 rules.")
    return [validate(r) for r in data]


def store(rule):
    """Add a rule, or replace the one with the same name."""
    rules = saved()
    for i, old in enumerate(rules):
        if old["name"].lower() == rule["name"].lower():
            rules[i] = rule
            return
    rules.append(rule)


def add_findings(findings, events):
    extra = [f for r in saved() if r["enabled"] for f in run(r, events)]
    return sorted(findings + extra, key=lambda f: (-SEVERITIES.index(f.severity), f.first))


def coverage(events):
    rows = []
    for r in saved():
        if r["enabled"]:
            n = sum((not r["event_ids"] or e.event_id in r["event_ids"])
                    and r["log"] in ("Any", channel_family(e)) for e in events)
            rows.append({"Detection": f"Custom: {r['name']}",
                         "Needs event": ", ".join(map(str, r["event_ids"])) or "any",
                         "Events found": n,
                         "Status": "Checked" if n else "No such events in these logs"})
    return rows


def fill_form(rule):
    s = st.session_state
    for key in ("name", "severity", "technique", "log", "match", "threshold", "minutes", "group_by"):
        s["cr_" + key] = rule[key]
    s.cr_ids = ", ".join(map(str, rule["event_ids"]))
    s.cr_distinct = rule["distinct"] or "Events"
    s.cr_count = len(rule["conditions"])
    for i, (name, operator, value) in enumerate(rule["conditions"]):
        s[f"cr_f{i}"], s[f"cr_o{i}"], s[f"cr_v{i}"] = name, operator, value


def options(base, key):
    """Dropdown choices, always including the value currently in the form."""
    current = st.session_state.get(key)
    return base + [current] if current and current not in base else base


def form(events):
    fields = sorted({k for e in events for k in e.data})
    a, b, c = st.columns([2, 1, 1])
    name = a.text_input("Rule name", key="cr_name")
    severity = b.selectbox("Severity", SEVERITIES, key="cr_severity")
    technique = c.selectbox("MITRE ID (type to search)", options(list(attack.TECHNIQUES), "cr_technique"),
                            key="cr_technique", accept_new_options=True,
                            format_func=lambda t: f"{t} {attack.name(t)}".strip())
    a, b, c, d = st.columns([2, 1, 1, 1])
    ids = a.text_input("Event IDs, separated by commas", key="cr_ids", placeholder="4688, 1")
    log = b.selectbox("Log", LOGS, key="cr_log")
    count = c.number_input("Conditions", 0, 8, key="cr_count")
    match = d.selectbox("Must match", ["all", "any"], key="cr_match",
                        format_func=lambda m: f"{m} conditions")
    conditions = []
    for i in range(count):
        a, b, c = st.columns(3)
        conditions.append([
            a.selectbox(f"Field {i + 1}", options(list(SPECIAL) + fields, f"cr_f{i}"),
                        key=f"cr_f{i}", accept_new_options=True),
            b.selectbox(f"Comparison {i + 1}", OPERATORS, key=f"cr_o{i}"),
            c.text_input(f"Value {i + 1}", key=f"cr_v{i}")])
    a, b, c, d = st.columns(4)
    threshold = a.number_input("Trigger at", 1, 10_000, key="cr_threshold",
                               help="1 means every match is reported.")
    distinct = b.selectbox("Count", options(["Events"] + fields, "cr_distinct"), key="cr_distinct",
                           help="Pick a field to count different values, such as different accounts.")
    minutes = c.number_input("Within minutes", 1, 1440, key="cr_minutes")
    group_by = d.selectbox("For the same", list(GROUPS), key="cr_group_by")
    id_list = [i for i in re.split(r"[,\s]+", ids) if i]
    if not all(i.isdecimal() for i in id_list):
        raise ValueError("Event IDs should be numbers separated by commas.")
    return make(name, severity, technique, id_list, log, match, conditions,
                threshold, minutes, group_by, "" if distinct == "Events" else distinct)


def show_tab(events):
    if "cr_name" not in st.session_state:
        fill_form(BLANK)
    st.write("Build a rule, test it on the loaded logs, then save it. Matching ignores upper and lower case.")
    st.caption("Start from an example:")
    for column, (name, rule) in zip(st.columns([1, 1.5, 1.3, .8]), [*EXAMPLES.items(), ("Clear form", BLANK)]):
        column.button(name, on_click=fill_form, args=(rule,), key="ex_" + name, width="stretch")

    draft = problem = None
    with st.container(border=True):
        try:
            draft = form(events)
        except ValueError as error:
            problem = error
        left, right, _ = st.columns([1, 1, 3])
        test = left.button("Test rule", width="stretch")
        save = right.button("Save rule", type="primary", width="stretch")
        if test or save:
            try:
                if problem:
                    raise problem
                draft = validate(draft)
            except ValueError as error:
                st.error(str(error))
            else:
                if save:
                    store(draft)
                    st.session_state.cr_message = f"Saved: {draft['name']}"
                    st.rerun()
                hits, found = matching(draft, events), run(draft, events)
                st.info(f"{len(hits):,} of {len(events):,} events match, giving {len(found):,} finding(s).")
                if len(hits) > 20 and len(hits) > len(events) * 0.2:
                    st.warning("This matches a large share of the log. Add a condition or raise the threshold.")
                if hits:
                    st.dataframe([{"Time (UTC)": f"{e.time:%Y-%m-%d %H:%M:%S}", "ID": e.event_id,
                                   "Detail": summarize(e)[:300]} for e in hits[:50]], width="stretch")
    if message := st.session_state.pop("cr_message", None):
        st.success(message)

    st.subheader("Your rules")
    rules = saved()
    if not rules:
        st.write("No custom rules yet.")
    for i, rule in enumerate(rules):
        a, b, c, d = st.columns([5, 1, 1, 1], vertical_alignment="center")
        a.write(f"**{rule['name']}** · {rule['severity']} · {rule['technique']}")
        on = b.toggle("On", rule["enabled"], key=f"on_{rule['name']}")
        c.button("Edit", key=f"ed_{i}", on_click=fill_form, args=(rule,), width="stretch")
        d.button("Delete", key=f"de_{i}", on_click=rules.pop, args=(i,), width="stretch")
        if on != rule["enabled"]:
            rule["enabled"] = on
            st.rerun()

    st.subheader("Keep your rules")
    st.write("Rules last until you close or refresh the page. Download them, then either load the file next time "
             "or put it next to app.py as custom_rules.json so it loads automatically.")
    if rules:
        st.download_button("Download rules", json.dumps(rules, indent=2), "custom_rules.json", "application/json")
    upload = st.file_uploader("Load rules from a file", type="json")
    if upload and st.button("Load these rules"):
        try:
            loaded = read_file(upload.getvalue())
        except ValueError as error:
            st.error(str(error))
        else:
            for rule in loaded:
                store(rule)
            st.session_state.cr_message = f"Loaded {len(loaded)} rule(s)."
            st.rerun()

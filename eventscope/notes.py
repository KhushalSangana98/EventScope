"""Case notes: the analyst's own decision and reasoning, added to the report."""
import hashlib
import json

import streamlit as st

DECISIONS = ["Not reviewed", "True positive", "Benign true positive", "False positive", "Needs more information"]
CONCLUSIONS = ["Open", "Confirmed incident", "Closed: benign", "Closed: false positive", "Escalated to L2"]
HELP = ("True positive: real malicious activity. Benign true positive: the rule was right, but the activity was "
        "approved. False positive: the rule was wrong.")


def key_of(f):
    text = "|".join([f.rule, f.title, f.host, f.user, f.source, f.first.isoformat()])
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def blank(case_id):
    return {"case": case_id, "analyst": "", "conclusion": "Open", "summary": "", "findings": {}}


def current(case_id):
    return st.session_state.setdefault("notes", {}).setdefault(case_id, blank(case_id))


def validate(raw, case_id):
    if not isinstance(raw, dict) or not isinstance(raw.get("findings"), dict):
        raise ValueError("This is not an EventScope notes file.")
    if raw.get("case") != case_id:
        raise ValueError(f"These notes are for case {str(raw.get('case'))[:20]}, but {case_id} is open.")
    clean = blank(case_id)
    for key in ("analyst", "summary"):
        clean[key] = str(raw.get(key) or "")[:5000]
    if raw.get("conclusion") in CONCLUSIONS:
        clean["conclusion"] = raw["conclusion"]
    for key, item in list(raw["findings"].items())[:2000]:
        if isinstance(item, dict) and item.get("decision") in DECISIONS:
            clean["findings"][str(key)] = {"decision": item["decision"], "note": str(item.get("note") or "")[:2000]}
    return clean


def decision(notes, f):
    return notes["findings"].get(key_of(f), {"decision": DECISIONS[0], "note": ""})


def show_tab(notes, findings, allow):
    case = notes["case"]
    version = st.session_state.get("notes_version", 0)       # new widget keys after loading a file
    st.write("Record what you decided and why. Your notes go into the report.")
    a, b = st.columns(2)
    notes["analyst"] = a.text_input("Analyst", notes["analyst"], key=f"n_an_{case}_{version}")
    notes["conclusion"] = b.selectbox("Case conclusion", CONCLUSIONS, CONCLUSIONS.index(notes["conclusion"]),
                                      key=f"n_co_{case}_{version}")
    notes["summary"] = st.text_area(
        "Case summary", notes["summary"], key=f"n_su_{case}_{version}", height=110,
        placeholder="What happened, how you confirmed it, and what was done about it")
    st.subheader("Findings")
    progress = st.empty()                    # filled in after the choices below are read
    for f in findings[:60]:
        key = key_of(f)
        item = decision(notes, f)
        with st.container(border=True):
            a, b, c = st.columns([2.4, 1.3, 2.2])
            a.text(f"{f.severity.upper()}  {f.title}\n{f.what}")
            chosen = b.selectbox("Decision", DECISIONS, DECISIONS.index(item["decision"]), key=f"n_d_{key}_{version}")
            note = c.text_input("Reasoning", item["note"], key=f"n_n_{key}_{version}")
            if chosen != DECISIONS[0] or note:
                notes["findings"][key] = {"decision": chosen, "note": note}
            else:
                notes["findings"].pop(key, None)
            if chosen in ("False positive", "Benign true positive"):
                st.button("Copy to allowlist form", key=f"n_a_{key}", on_click=allow, args=(f,),
                          help="Then open the Tuning tab to check it and add a reason.")
    reviewed = sum(decision(notes, f)["decision"] != DECISIONS[0] for f in findings)
    progress.caption(f"{reviewed} of {len(findings)} reviewed. {HELP}")
    if len(findings) > 60:
        st.caption(f"First 60 of {len(findings)} findings shown.")
    st.caption("Notes last until you refresh the page. Save them to continue later with the same log file.")
    a, b = st.columns(2, vertical_alignment="bottom")
    a.download_button("Save notes", json.dumps(notes, indent=2), f"{case}_notes.json", "application/json")
    upload = b.file_uploader("Load saved notes", type="json", key="n_upload")
    if upload and b.button("Load these notes"):
        try:
            loaded = validate(json.loads(upload.getvalue().decode("utf-8-sig")), case)
        except ValueError as error:
            st.error(str(error) if not isinstance(error, json.JSONDecodeError) else "This is not a valid JSON file.")
        else:
            st.session_state.notes[case] = loaded
            st.session_state.notes_version = version + 1
            st.rerun()

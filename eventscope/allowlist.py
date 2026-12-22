"""Known-good activity. Matching findings are hidden, never deleted."""
import json
import re
from fnmatch import fnmatchcase
from pathlib import Path

import streamlit as st

FILE = Path(__file__).parent.parent / "allowlist.json"
ANY = "Any finding"
FIELDS = {"user": "Account", "source": "Source IP or computer", "host": "Computer", "text": "Evidence text"}


def validate(raw):
    if not isinstance(raw, dict):
        raise ValueError("Each allowlist entry should be an object.")
    e = {k: str(raw.get(k) or "").strip() for k in ("finding", "reason", *FIELDS)}
    e["finding"] = e["finding"] or ANY
    if any(len(v) > 500 for v in e.values()):
        raise ValueError("Allowlist values must be under 500 characters.")
    if not any(e[k].strip("*? ") for k in FIELDS):
        raise ValueError("Fill in at least one of account, source, computer or evidence text.")
    if len(e["reason"]) < 5:
        raise ValueError("Give a reason, such as a ticket number or who approved it.")
    return e


def fits(value, pattern):
    """Exact match, ignoring case. * stands for any text."""
    return fnmatchcase(value.lower(), pattern.lower().replace("[", "[[]"))


def matches(entry, f):
    if entry["finding"] not in (ANY, f.title):
        return False
    evidence = "\n".join([f.what, *f.details])
    return ((not entry["user"] or fits(f.user, entry["user"]))
            and (not entry["source"] or fits(f.source, entry["source"]))
            and (not entry["host"] or fits(f.host, entry["host"]))
            and (not entry["text"] or fits(evidence, f"*{entry['text']}*")))


def split(findings):
    """Return (findings to show, [(hidden finding, entry that hid it)])."""
    shown, hidden = [], []
    for f in findings:
        entry = next((e for e in saved() if matches(e, f)), None)
        if entry:
            hidden.append((f, entry))
        else:
            shown.append(f)
    return shown, hidden


def describe(entry):
    parts = [f"{label.lower()} {entry[k]}" for k, label in FIELDS.items() if entry[k]]
    return f"{entry['finding']} where {' and '.join(parts)}"


def read_file(content):
    try:
        data = json.loads(content.decode("utf-8-sig"))
    except ValueError as exc:
        raise ValueError("This is not a valid JSON file.") from exc
    if not isinstance(data, list) or len(data) > 500:
        raise ValueError("The file should be a list of up to 500 entries.")
    return [validate(e) for e in data]


def saved():
    if "allowlist" not in st.session_state:
        st.session_state.allowlist = []
        if FILE.exists():
            try:
                st.session_state.allowlist = read_file(FILE.read_bytes())
            except ValueError as error:
                st.warning(f"allowlist.json was not loaded. {error}")
    return st.session_state.allowlist


def fill_form(f=None):
    s = st.session_state
    s.al_finding = f.title if f else ANY
    s.al_user, s.al_source, s.al_host = (f.user, f.source, f.host) if f else ("", "", "")
    s.al_text = s.al_reason = ""
    if f and f.details:                       # keep the entry tied to this exact evidence
        s.al_text = re.split(r"\n", f.details[0])[0][:200]


def show_tab(findings, hidden):
    if "al_finding" not in st.session_state:
        fill_form()
    st.write("Mark activity you have checked and know is safe. Matching findings no longer affect the verdict, "
             "but stay listed here and in the report.")
    if findings:
        names = {i: f"{f.title}: {f.what[:90]}" for i, f in enumerate(findings[:200])}
        a, b = st.columns([4, 1], vertical_alignment="bottom")
        pick = a.selectbox("Start from a finding", list(names), format_func=names.get)
        b.button("Fill form", on_click=fill_form, args=(findings[pick],), width="stretch")
    with st.container(border=True):
        titles = sorted({f.title for f in findings} | {f.title for f, _ in hidden})
        current = st.session_state.al_finding
        options = [ANY] + titles + ([current] if current not in titles + [ANY] else [])
        entry = {"finding": st.selectbox("Finding type", options, key="al_finding")}
        for column, (key, label) in zip(st.columns(4), FIELDS.items()):
            entry[key] = column.text_input(label, key=f"al_{key}")
        entry["reason"] = st.text_input("Reason (required)", key="al_reason",
                                        placeholder="CHG0012345: monthly patching by IT")
        st.caption("Filled boxes must all match. Use * for any text, such as svc-backup*. Fill in as many as you can: "
                   "a broad entry can hide a real attack.")
        a, b, _ = st.columns([1, 1.3, 2.2])
        test, add = a.button("Test entry", width="stretch"), b.button("Add to allowlist", type="primary", width="stretch")
        if test or add:
            try:
                entry = validate({**entry, "reason": entry["reason"] or ("testing" if not add else "")})
            except ValueError as error:
                st.error(str(error))
            else:
                hits = [f for f in findings if matches(entry, f)]
                if add:
                    saved().append(entry)
                    st.session_state.al_message = f"Added. {len(hits)} finding(s) are now hidden."
                    st.rerun()
                st.info(f"This would hide {len(hits)} finding(s)" + (": " + ", ".join(
                    sorted({f"{f.title} ({f.severity})" for f in hits})) if hits else "."))
                if entry["finding"] == ANY and sum(bool(entry[k]) for k in FIELDS) == 1:
                    st.warning("This entry is very broad. If this account or computer is ever compromised, "
                               "EventScope will not tell you. Choose a finding type too.")
    if message := st.session_state.pop("al_message", None):
        st.success(message)
    st.subheader("Allowlist")
    if not saved():
        st.write("No entries yet.")
    for i, e in enumerate(saved()):
        a, b = st.columns([6, 1], vertical_alignment="center")
        count = sum(entry is e for _, entry in hidden)
        a.text(f"{describe(e)}\nReason: {e['reason']}  |  Hiding {count} now")
        b.button("Remove", key=f"al_del_{i}", on_click=saved().pop, args=(i,), width="stretch")
    st.caption("Entries last until you refresh the page. Download them, then load the file next time or put it next to "
               "app.py as allowlist.json. Do not publish it: it shows what you do not monitor.")
    if saved():
        st.download_button("Download allowlist", json.dumps(saved(), indent=2), "allowlist.json", "application/json")
    upload = st.file_uploader("Load an allowlist", type="json", key="al_upload")
    if upload and st.button("Load this allowlist"):
        try:
            loaded = read_file(upload.getvalue())
        except ValueError as error:
            st.error(str(error))
        else:
            saved().extend(e for e in loaded if e not in saved())
            st.session_state.al_message = f"Loaded {len(loaded)} entries."
            st.rerun()

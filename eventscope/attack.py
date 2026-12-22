"""MITRE ATT&CK technique names and tactics, from MITRE's own published data."""
import json
from pathlib import Path

_DATA = json.loads(Path(__file__).with_name("attack.json").read_text(encoding="utf-8"))
VERSION = _DATA["version"]
TECHNIQUES = {k: (name, tactics) for k, (name, tactics) in _DATA["techniques"].items()}
TACTICS = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Stealth",
           "Defense Impairment", "Credential Access", "Discovery", "Lateral Movement",
           "Collection", "Command and Control", "Exfiltration", "Impact"]


def name(technique):
    return TECHNIQUES.get(technique, ("", []))[0]

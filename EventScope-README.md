# EventScope

[![EventScope: find the attack in Windows logs](docs/eventscope.jpg)](https://eventscope.streamlit.app/)

**Drop in a Windows event log and see what looks like an attack, why, in what order, and what to do next.**

EventScope is a free triage tool for `.evtx` files. It needs no API keys and makes no outside lookups.

### [Try the live demo →](https://eventscope.streamlit.app/)

Keep the built-in sample ticked and select **Run analysis**. Never upload company logs to a public copy of this app.

[See it work](#see-it-work) · [Run it](#run-it) · [What it detects](#what-it-detects) · [Risk score](#risk-score) · [Limits](#limits)

## What you get

- **A verdict and risk score,** with the evidence behind each finding
- **An attack timeline** that puts everything in order
- **Decoded PowerShell,** so hidden commands are readable
- **Sessions:** follow a Logon ID from logon to logoff and see everything that user did
- **A process tree** of which program started which, from event 4688 or Sysmon 1
- **MITRE ATT&CK mapping** of what was found
- **Case notes and a report** that record your decision and reasoning

## See it work

| Findings with decoded PowerShell | Attack timeline |
|---|---|
| ![Findings](docs/findings.png) | ![Timeline](docs/timeline.png) |

| Process tree | Session tracking |
|---|---|
| ![Process tree](docs/process_tree.png) | ![Sessions](docs/sessions.png) |

| MITRE ATT&CK map | Case notes |
|---|---|
| ![ATT&CK map](docs/attack_map.png) | ![Case notes](docs/case_notes.png) |

All screenshots use the built-in, made-up sample.

## Run it

Needs Python 3.10 or newer.

```bash
git clone https://github.com/KhushalSangana98/EventScope.git
cd EventScope
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

These commands are for Windows. On Mac or Linux, use `source .venv/bin/activate` for the fourth line.

### Get a log to analyze

On your own PC, open PowerShell as administrator:

```powershell
wevtutil epl Security $env:USERPROFILE\Desktop\Security.evtx
wevtutil epl System $env:USERPROFILE\Desktop\System.evtx
```

For real attack examples, see [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES).

## What it detects

| Stage | Examples |
|---|---|
| **Getting in** | Brute force, password spraying, a successful logon after failures, RDP from the internet |
| **Running code** | Suspicious processes, command lines and PowerShell scripts |
| **Staying in** | New accounts, new admins, services, scheduled tasks, registry, startup folder and WMI persistence |
| **Stealing credentials** | Kerberoasting, AS-REP roasting, DCSync, LSASS memory access |
| **Moving and hiding** | Pass-the-hash, PsExec-style access, process injection, cleared logs, Defender turned off |

<details>
<summary><b>All 24 detections, with event IDs and ATT&CK techniques</b></summary>

<br>

| Detection | Event IDs | MITRE ATT&CK |
|---|---|---|
| Brute force | 4625, 4768, 4771 | T1110.001 |
| Password spraying, username guessing | 4625, 4768, 4771 | T1110.003 |
| Successful logon after failures | 4624, 4768 | T1078 |
| RDP logon from the internet | 4624 type 10 | T1021.001 |
| New account | 4720 | T1136 |
| Account added to an admin group | 4728, 4732, 4756 | T1098.007 |
| Service installed | 7045, 4697 | T1543.003 |
| Scheduled task created | 4698 | T1053.005 |
| Suspicious process or command line | 4688, Sysmon 1 | 30+ patterns, including T1059.001, T1003.002, T1218, T1490 |
| Suspicious PowerShell script | 4104 | T1059.001 |
| Event log cleared | 1102, 104 | T1685.005 (was T1070.001 before ATT&CK v19) |
| Defender alert or protection off | 1116, 5001 | T1204.002, T1685 |
| Kerberoasting | 4769 | T1558.003 |
| AS-REP roasting | 4768 | T1558.004 |
| DCSync | 4662 | T1003.006 |
| Pass-the-hash | 4624 type 9 | T1550.002 |
| SID history, DSRM password | 4765, 4794 | T1134.005, T1098 |
| PsExec-style remote access | 5145 | T1021.002 |
| Registry persistence, UAC bypass, weakened settings | Sysmon 13 | T1547.001, T1547.004, T1546.012, T1548.002, T1112 |
| Startup folder file | Sysmon 11 | T1547.001 |
| WMI persistence | Sysmon 20 | T1546.003 |
| LSASS memory access | Sysmon 10 | T1003.001 |
| Process injection | Sysmon 8 | T1055 |
| Discovery commands in a short time | 4688, Sysmon 1 | T1082 |

</details>

The **ATT&CK map** tab shows every technique covered. IDs, names and tactics are tested against MITRE ATT&CK v20.1 (`eventscope/attack.json`). (c) The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

## Tune it to your environment

Both are under the **Tuning** tab, and neither needs code.

- **Custom rules:** build, test, save, edit or switch off your own rules. They last until the page is refreshed, so use **Download rules** to keep them. Put the file next to `app.py` as `custom_rules.json` to load it automatically. If you publish that file, everyone using your app gets those rules.
- **Allowlist:** hide activity you know is safe. Every entry needs a reason, and hidden findings stay listed in the report. Put the file next to `app.py` as `allowlist.json` to load it automatically. `.gitignore` keeps it out of GitHub, because it shows what you do not monitor.

## Risk score

The worst finding sets the band, and other kinds of finding add points within it.

| Worst finding | Score |
|---|---|
| Critical | 80 to 100 |
| High | 50 to 79 |
| Medium | 25 to 49 |
| Low | 5 to 19 |

The score ranks cases for triage. It is not a probability.

## How it was tested

- 278 attack logs from EVTX-ATTACK-SAMPLES, to check that rules fire.
- Ordinary Windows logs from the test data of public projects (omerbenamram/evtx, python-evtx, plaso, Velocidex/evtx), to find false positives. This led to lower severity for Windows Setup accounts, domain and Entra joins, and computer account failures.

Run the unit tests with `pip install pytest`, then `python -m pytest`.

## Limits

- Rules find known patterns only. "No attack pattern found" does not mean a machine is clean.
- It does not detect every technique. DLL side-loading, named pipe abuse, DNS tunnelling and data theft are not covered.
- Windows must have logged the events. Process creation (4688) and its command line are off by default.
- Very large logs are limited to the newest 150,000 events per file.
- An analyst should confirm every finding.

## How it's built

Python and Streamlit.

<details>
<summary><b>Project files</b></summary>

<br>

| File | Job |
|---|---|
| `eventscope/parser.py` | Reads the binary file into simple event objects |
| `eventscope/knowledge.py` | Meanings of event IDs, logon types and failure codes |
| `eventscope/detections.py` | Detection rules, verdict and coverage check |
| `eventscope/detections_advanced.py` | Active Directory, registry, memory and discovery rules |
| `eventscope/attack.py`, `attack.json` | MITRE technique names and tactics |
| `eventscope/custom_rules.py` | Custom rules tab and rule engine |
| `eventscope/sessions.py` | Groups events by Logon ID |
| `eventscope/proctree.py` | Builds the process tree |
| `eventscope/allowlist.py` | Known-good activity |
| `eventscope/notes.py` | Case notes and decisions |
| `eventscope/timeline.py` | Puts evidence in time order and folds repeats |
| `eventscope/report.py` | HTML report and CSV |
| `eventscope/ui.py` | Console design: styles, gauge and cards |
| `app.py` | Page layout |

</details>

## License

Released under the [MIT License](LICENSE). The JetBrains Mono font in `static/` is under the SIL Open Font License.

---

Built by **Khushal Sangana**, SOC analyst. [Portfolio](https://khushalsangana98.github.io) · [LinkedIn](https://www.linkedin.com/in/khushalsangana/) · [PhishScope](https://github.com/KhushalSangana98/PhishScope) · [SixtySec](https://github.com/KhushalSangana98/SixtySec)

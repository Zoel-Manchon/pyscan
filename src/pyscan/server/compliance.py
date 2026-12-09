"""Compliance reports: what pyscan measured, set against IEC 62443-3-3 and NIS2 Article 21.

A report is evidence for an assessment, not the assessment. Each requirement
is marked with one of three words, and they mean exactly this:

- covered: pyscan holds current evidence for the part of the requirement a
  passive OT monitor can measure, and that evidence passes the check written
  next to it;
- partial: pyscan holds some evidence, but it is old, incomplete, or the
  requirement asks for more than watching a network can show;
- not measured: pyscan has nothing to say about it. This is never shown as
  covered, and a requirement pyscan cannot see (passwords on the PLCs, staff
  training, a supplier's contract) is not measured however clean the rest is.

Every figure comes from the console's own database at the moment the report
is made, and the report says when. The console's own controls (its accounts,
its audit log, its backups) are evidence about the console, not about the
control system, and the report says so where it uses them.

Exports are Markdown and a self-contained HTML page made to print; neither
needs a PDF library. Device text in them is escaped for its format.
"""

from __future__ import annotations

import html
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

Row = dict[str, Any]
DAY = 86_400.0

COVERED, PARTIAL, NOT_MEASURED = "covered", "partial", "not_measured"
STATUS_WORDS = {COVERED: "Covered", PARTIAL: "Partial", NOT_MEASURED: "Not measured"}
STATUS_MARK = {COVERED: "●", PARTIAL: "◐", NOT_MEASURED: "○"}
CLEARTEXT = ("modbus", "dnp3", "s7", "enip", "ethernet/ip", "bacnet", "iec104")


@dataclass(frozen=True, slots=True)
class Finding:
    status: str
    evidence: tuple[str, ...]
    gap: str


@dataclass(frozen=True, slots=True)
class Requirement:
    ref: str
    title: str
    group: str
    check: Callable[[Row], Finding]


# -- reading the figures ------------------------------------------------------------------
def _ago(facts: Row, ts: float | None) -> str:
    if not ts:
        return "never"
    days = (facts["now"] - ts) / DAY
    if days * 24 < 1:
        return "under an hour ago"
    if days < 1:
        return f"{round(days * 24)} h ago"
    return f"{round(days)} days ago"


def _day(ts: float | None) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(ts)) if ts else "never"


def _within(facts: Row, ts: float | None, days: float) -> bool:
    return bool(ts) and facts["now"] - float(ts or 0) <= days * DAY


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _console_note(facts: Row) -> str:
    return ("served, with personal accounts and roles" if facts["accounts"]["served"]
            else "a desktop window for the person at its keyboard")


# -- the checks ------------------------------------------------------------------------------
def _not_measured(gap: str, *evidence: str) -> Callable[[Row], Finding]:
    def check(_facts: Row) -> Finding:
        return Finding(NOT_MEASURED, tuple(evidence), gap)
    return check


def _inventory(facts: Row) -> Finding:
    inv = facts["inventory"]
    if not inv["devices"]:
        return Finding(NOT_MEASURED, (), "No device is in the inventory yet: monitor, replay a capture, or sweep.")
    share = inv["identified"] / inv["devices"]
    evidence = (
        f"{_plural(inv['devices'], 'device')} in the inventory across {_plural(len(facts['sites']), 'site')}, "
        f"{inv['identified']} identified by vendor and product ({share:.0%}), {inv['firmware']} with firmware known.",
        f"Newest sighting: {_ago(facts, inv['last_seen'])}.",
    )
    if share >= 0.8 and _within(facts, inv["last_seen"], 30):
        return Finding(COVERED, evidence, "Check: at least 80% of devices identified, seen in the last 30 days.")
    return Finding(PARTIAL, evidence, "Fewer than 80% of devices are identified, or none was seen in 30 days.")


def _segmentation(facts: Row) -> Finding:
    base = facts["baseline"]
    if not base["sites_with_baseline"]:
        return Finding(NOT_MEASURED, (), "No baseline has been learned: pyscan has not observed which flows exist.")
    evidence = (
        f"A learned communication matrix at {_plural(base['sites_with_baseline'], 'site')}: "
        f"{_plural(base['edges'], 'allowed flow')}.",
        f"{_plural(base['open_deviations'], 'open deviation')} (traffic outside the matrix, not yet worked).",
    )
    return Finding(PARTIAL, evidence, "Watching traffic shows which flows exist and which are new; it cannot show "
                   "that a firewall or a VLAN enforces the zones.")


def _monitoring(facts: Row) -> Finding:
    mon = facts["monitoring"]
    evidence = (
        f"Last monitoring: {'running now' if mon['running'] else _ago(facts, mon['last'])}; "
        f"{_plural(mon['sensors'], 'sensor')} enrolled.",
        f"Alarms in the last 30 days: {mon['raised']} raised, {mon['worked']} acknowledged or closed, "
        f"{mon['unacknowledged']} waiting.",
    )
    if not mon["last"] and not mon["running"]:
        rehearsed = (f"{_plural(mon.get('replays', 0), 'capture')} replayed: an exercise, not monitoring.",
                     ) if mon.get("replays") else ()
        return Finding(NOT_MEASURED, rehearsed, "No live traffic has been monitored, here or by a sensor.")
    recent = mon["running"] or _within(facts, mon["last"], 1)
    if recent and facts["baseline"]["sites_with_baseline"]:
        return Finding(COVERED, evidence, "Check: monitoring in the last 24 hours, against a learned baseline.")
    return Finding(PARTIAL, evidence, "Monitoring is not current (24 hours), or runs without a learned baseline.")


def _incidents(facts: Row) -> Finding:
    mon = facts["monitoring"]
    if not mon["last"] and not mon["running"]:
        return Finding(NOT_MEASURED, (), "No live traffic has been monitored, so no incident could be handled here.")
    worked = mon["worked"] / mon["raised"] if mon["raised"] else 1.0
    forwards = facts["forwarding"]
    evidence = (
        f"Alarms in the last 30 days: {mon['raised']} raised, {worked:.0%} acknowledged or closed.",
        f"Incident reports written: {facts['reports']}. Forwarding: {_plural(forwards['siem'], 'SIEM destination')}, "
        f"{_plural(forwards['webhooks'], 'webhook')}.",
        f"Remediation tasks from alarms: {facts['tasks']['from_alerts']}.",
    )
    if worked >= 0.9 and (forwards["siem"] or forwards["webhooks"]) and _within(facts, mon["last"] or facts["now"], 1):
        return Finding(COVERED, evidence, "Check: 90% of recent alarms worked, alarms forwarded, monitoring current. "
                       "The written procedure itself is not measured.")
    return Finding(PARTIAL, evidence, "Fewer than 90% of recent alarms were worked, nothing forwards alarms, or "
                   "monitoring is not current. The written procedure is not measured.")


def _vulnerabilities(facts: Row) -> Finding:
    vul = facts["vulnerabilities"]
    if not vul["feeds"]:
        return Finding(NOT_MEASURED, (), "No vulnerability feed has been imported.")
    evidence = (
        f"Newest feed imported {_ago(facts, vul['imported'])}; {_plural(vul['advisories'], 'advisory', 'advisories')} "
        "on file.",
        f"{_plural(vul['matches'], 'match', 'matches')} on {_plural(vul['devices'], 'device')}, "
        f"{vul['exploited']} known exploited; {vul['tracked']} of them have a remediation task.",
    )
    if _within(facts, vul["imported"], 30) and vul["tracked"] >= vul["matches"]:
        return Finding(COVERED, evidence, "Check: a feed from the last 30 days, and a task for every match.")
    return Finding(PARTIAL, evidence, "The newest feed is over 30 days old, or some matches have no task.")


def _risk(facts: Row) -> Finding:
    tasks = facts["tasks"]
    if not tasks["total"] and not facts["vulnerabilities"]["matches"]:
        return Finding(NOT_MEASURED, (), "No risk has been recorded here: no task, no vulnerability match.")
    evidence = (
        f"Remediation tasks: {tasks['open']} open ({tasks['overdue']} overdue), {tasks['done']} done, "
        f"{tasks['accepted']} accepted risks, each with a recorded reason.",
    )
    return Finding(PARTIAL, evidence, "pyscan records risks it found and what was decided; the organisation's risk "
                   "analysis and its policies are documents pyscan does not see.")


def _effectiveness(facts: Row) -> Finding:
    tasks = facts["tasks"]
    if not tasks["done"] and not tasks["accepted"]:
        return Finding(NOT_MEASURED, (), "No remediation task has been closed yet.")
    evidence = (f"{tasks['done']} tasks done and {tasks['accepted']} risks accepted, each change in the audit log.",)
    return Finding(PARTIAL, evidence, "Closed tasks show measures being carried out; assessing their effectiveness "
                   "is a review pyscan does not perform.")


def _audit(facts: Row) -> Finding:
    aud = facts["audit"]
    if not aud["entries"]:
        return Finding(NOT_MEASURED, (), "The console has recorded nothing yet.")
    keep = facts["retention"].get("audit_days")
    evidence = (
        f"The console's audit log: {_plural(aud['entries'], 'entry', 'entries')} since {_day(aud['first'])}; kept "
        f"{'for good' if not keep else f'for {keep} days'}.",
    )
    return Finding(PARTIAL, evidence, "This is the console's own audit log (who scanned, learned, accepted, "
                   "exported). The control system's audit trail is not measured.")


def _audit_storage(facts: Row) -> Finding:
    if not facts["audit"]["entries"]:
        return Finding(NOT_MEASURED, (), "The console has recorded nothing yet.")
    keep = facts["retention"].get("audit_days")
    evidence = (f"Audit retention: {'kept for good' if not keep else f'{keep} days'}; database "
                f"{facts['database_size'] // 1024} KiB.",)
    return Finding(PARTIAL, evidence, "Covers the console's own log only.")


def _backup(facts: Row) -> Finding:
    last = facts["backups"].get("last")
    if not last:
        return Finding(NOT_MEASURED, (), "No backup of the console has been recorded (pyscan data backup).")
    evidence = (f"Console backups recorded: {facts['backups']['count']}, the newest {_ago(facts, last)}.",)
    gap = "This is the monitoring console's own data. Backups of the control system are not measured."
    if not _within(facts, last, 7):
        gap = "The newest backup is over 7 days old. " + gap
    return Finding(PARTIAL, evidence, gap)


def _baseline_config(facts: Row) -> Finding:
    base = facts["baseline"]
    if not base["versions"]:
        return Finding(NOT_MEASURED, (), "No baseline has been learned or declared.")
    evidence = (f"{_plural(base['versions'], 'baseline version')} recorded, each with its author; accepted "
                "deviations are audited.",)
    return Finding(PARTIAL, evidence, "The baseline records the network's expected flows; device configurations "
                   "are not read.")


def _asset_management(facts: Row) -> Finding:
    inventory = _inventory(facts)
    if inventory.status == NOT_MEASURED:
        return inventory
    console = f"The console itself is {_console_note(facts)}."
    return Finding(PARTIAL, (*inventory.evidence, console), "Asset management is measured from the network; "
                   "personnel security and access control policies are not.")


def _crypto(facts: Row) -> Finding:
    count = facts["inventory"]["cleartext"]
    evidence = (f"{_plural(count, 'device')} seen speaking industrial protocols without encryption (Modbus/TCP, "
                "DNP3, S7, EtherNet/IP and the like).",) if count else ()
    return Finding(NOT_MEASURED, evidence, "pyscan does not measure whether traffic is encrypted where it should be.")


def _identity(facts: Row) -> Finding:
    console = f"The console itself is {_console_note(facts)}" + (
        ", with single sign-on." if facts["accounts"]["sso"] else ".")
    return Finding(NOT_MEASURED, (console,), "The control system's own accounts and authentication are out of "
                   "pyscan's sight.")


# -- the frameworks ----------------------------------------------------------------------------
FRAMEWORKS: dict[str, tuple[str, str, tuple[Requirement, ...]]] = {
    "iec62443": ("IEC 62443-3-3", "System security requirements and security levels", (
        Requirement("SR 1.1", "Human user identification and authentication", "FR 1 Identification and "
                    "authentication control", _identity),
        Requirement("SR 2.8", "Auditable events", "FR 2 Use control", _audit),
        Requirement("SR 2.9", "Audit storage capacity", "FR 2 Use control", _audit_storage),
        Requirement("SR 3.2", "Malicious code protection", "FR 3 System integrity",
                    _not_measured("pyscan does not inspect hosts for malicious code.")),
        Requirement("SR 4.1", "Information confidentiality", "FR 4 Data confidentiality", _crypto),
        Requirement("SR 5.1", "Network segmentation", "FR 5 Restricted data flow", _segmentation),
        Requirement("SR 5.2", "Zone boundary protection", "FR 5 Restricted data flow",
                    _not_measured("Boundary devices (firewalls, data diodes) are not read.")),
        Requirement("SR 6.1", "Audit log accessibility", "FR 6 Timely response to events", _audit),
        Requirement("SR 6.2", "Continuous monitoring", "FR 6 Timely response to events", _monitoring),
        Requirement("SR 7.3", "Control system backup", "FR 7 Resource availability", _backup),
        Requirement("SR 7.6", "Network and security configuration settings", "FR 7 Resource availability",
                    _baseline_config),
        Requirement("SR 7.8", "Control system component inventory", "FR 7 Resource availability", _inventory),
    )),
    "nis2": ("NIS2 Article 21(2)", "Cybersecurity risk-management measures", (
        Requirement("21(2)(a)", "Risk analysis and information system security policies", "Article 21(2)", _risk),
        Requirement("21(2)(b)", "Incident handling", "Article 21(2)", _incidents),
        Requirement("21(2)(c)", "Business continuity, backup management and crisis management", "Article 21(2)",
                    _backup),
        Requirement("21(2)(d)", "Supply chain security", "Article 21(2)",
                    _not_measured("Suppliers and their contracts are not something a network monitor sees.")),
        Requirement("21(2)(e)", "Security in acquisition, development and maintenance, including vulnerability "
                    "handling", "Article 21(2)", _vulnerabilities),
        Requirement("21(2)(f)", "Assessing the effectiveness of risk-management measures", "Article 21(2)",
                    _effectiveness),
        Requirement("21(2)(g)", "Basic cyber hygiene practices and training", "Article 21(2)",
                    _not_measured("Training and hygiene practices are not measured.")),
        Requirement("21(2)(h)", "Cryptography and encryption", "Article 21(2)", _crypto),
        Requirement("21(2)(i)", "Human resources security, access control and asset management", "Article 21(2)",
                    _asset_management),
        Requirement("21(2)(j)", "Multi-factor authentication and secured communications", "Article 21(2)", _identity),
    )),
}


def assess(framework: str, facts: Row) -> Row:
    if framework not in FRAMEWORKS:
        raise KeyError(framework)
    name, subtitle, requirements = FRAMEWORKS[framework]
    rows = []
    for requirement in requirements:
        finding = requirement.check(facts)
        rows.append({"ref": requirement.ref, "title": requirement.title, "group": requirement.group,
                     "status": finding.status, "evidence": list(finding.evidence), "gap": finding.gap})
    totals = {status: sum(row["status"] == status for row in rows) for status in (COVERED, PARTIAL, NOT_MEASURED)}
    return {"framework": framework, "name": name, "subtitle": subtitle, "made_at": facts["now"],
            "site": facts["console_site"], "sites": facts["sites"], "requirements": rows, "totals": totals}


INTRO = ("What pyscan measured, set against {name}. This is evidence for an assessment, not an assessment. "
         "Covered means pyscan holds current evidence that passes the check written beside it; partial means some "
         "evidence, or a requirement larger than a network monitor can see; not measured means pyscan has nothing "
         "to say, and is never counted as covered.")


def markdown(report: Row) -> str:
    def cell(text: str) -> str:
        return " ".join(str(text).split()).replace("|", "\\|")

    made = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(report["made_at"]))
    lines = [f"# {report['name']}: {report['subtitle']}", "",
             f"Made by pyscan on {made}, for {', '.join(cell(s) for s in report['sites'])}.", "",
             INTRO.format(name=report["name"]), "",
             f"**{report['totals'][COVERED]} covered, {report['totals'][PARTIAL]} partial, "
             f"{report['totals'][NOT_MEASURED]} not measured** of {len(report['requirements'])} requirements.", "",
             "| Requirement | Status | Evidence | What is missing |", "| --- | --- | --- | --- |"]
    for row in report["requirements"]:
        evidence = "<br>".join(cell(e) for e in row["evidence"]) or "-"
        lines.append(f"| {row['ref']} {cell(row['title'])} | {STATUS_MARK[row['status']]} "
                     f"{STATUS_WORDS[row['status']]} | {evidence} | {cell(row['gap'])} |")
    lines.append("")
    return "\n".join(lines)


def page(report: Row) -> str:
    """A self-contained page to print: no script, no outside resource, every value escaped."""
    def e(text: Any) -> str:
        return html.escape(str(text), quote=True)

    made = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(report["made_at"]))
    rows = []
    for row in report["requirements"]:
        evidence = "".join(f"<li>{e(item)}</li>" for item in row["evidence"]) or "<li>None</li>"
        rows.append(
            f"<tr><th scope=\"row\">{e(row['ref'])}<span>{e(row['title'])}</span></th>"
            f"<td class=\"{e(row['status'])}\">{STATUS_MARK[row['status']]} {STATUS_WORDS[row['status']]}</td>"
            f"<td><ul>{evidence}</ul></td><td>{e(row['gap'])}</td></tr>")
    totals = report["totals"]
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{e(report['name'])} - pyscan</title>
<style>
body {{ font: 10.5pt/1.45 "Segoe UI", system-ui, sans-serif; color: #1d232b; margin: 2cm; }}
h1 {{ font-size: 17pt; margin: 0 0 4pt; }} .made {{ color: #555; margin: 0 0 12pt; }}
.intro {{ max-width: 46em; }} .totals {{ font-weight: 600; margin: 10pt 0 14pt; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border-top: 1px solid #c9ced6; padding: 6pt 8pt 6pt 0; text-align: left; vertical-align: top; }}
thead th {{ border-top: 0; font-size: 9pt; color: #555; }}
tbody th span {{ display: block; font-weight: 400; }} ul {{ margin: 0; padding-left: 1.1em; }}
.covered {{ color: #1c6b38; font-weight: 600; }} .partial {{ color: #8a5a00; font-weight: 600; }}
.not_measured {{ color: #555; font-weight: 600; }}
tr {{ page-break-inside: avoid; }} @page {{ margin: 1.5cm; }}
</style></head><body>
<h1>{e(report['name'])}: {e(report['subtitle'])}</h1>
<p class="made">Made by pyscan on {e(made)}, for {e(', '.join(report['sites']))}.</p>
<p class="intro">{e(INTRO.format(name=report['name']))}</p>
<p class="totals">{totals[COVERED]} covered, {totals[PARTIAL]} partial, {totals[NOT_MEASURED]} not measured
of {len(report['requirements'])} requirements.</p>
<table><thead><tr><th scope="col">Requirement</th><th scope="col">Status</th><th scope="col">Evidence</th>
<th scope="col">What is missing</th></tr></thead><tbody>
{''.join(rows)}
</tbody></table></body></html>
"""

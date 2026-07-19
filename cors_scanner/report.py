"""Output formats: human-readable, JSON, SARIF 2.1.0 and Markdown."""

import datetime
import json
import os
import sys

from . import __version__, engine
from .references import ref

TOOL_NAME = "cors-misconfig-scanner"
TOOL_URL = "https://github.com/cross-origin-com/cors-misconfig-scanner"

_ANSI = {
    "critical": "\033[1;97;41m",
    "high": "\033[1;31m",
    "medium": "\033[1;33m",
    "low": "\033[36m",
    "info": "\033[90m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "reset": "\033[0m",
}


def colour_enabled(stream=None, force=None):
    """Colour on only for a real terminal, honouring NO_COLOR."""
    if force is not None:
        return force
    if os.environ.get("NO_COLOR"):
        return False
    stream = stream or sys.stdout
    return bool(getattr(stream, "isatty", lambda: False)())


class _Paint(object):
    def __init__(self, enabled):
        self.enabled = enabled

    def __call__(self, text, key):
        if not self.enabled or key not in _ANSI:
            return text
        return "%s%s%s" % (_ANSI[key], text, _ANSI["reset"])


def _timestamp():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Human-readable
# ---------------------------------------------------------------------------

def render_text(results, fail_on="high", colour=False, min_severity="info"):
    paint = _Paint(colour)
    out = []

    for result in results:
        out.append("")
        out.append(paint("== %s" % result.target, "bold"))
        if result.error:
            out.append("   %s %s" % (paint("unreachable:", "high"), result.error))
            continue
        shown = [
            f for f in result.findings if engine.at_or_above(f.severity, min_severity)
        ]
        if not shown:
            out.append("   no CORS misconfigurations detected by this probe suite")
            continue
        for finding in shown:
            badge = paint(" %s " % finding.severity.upper(), finding.severity)
            out.append("")
            out.append("   %s %s  %s" % (badge, finding.title, paint("[%s]" % finding.id, "dim")))
            for line in finding.evidence_lines():
                out.append("     %s" % paint(line, "dim"))
            out.append("     Why:         %s" % _wrap(finding.why, 18))
            out.append("     Remediation: %s" % _wrap(finding.remediation, 18))
            if finding.note:
                out.append("     Note:        %s" % _wrap(finding.note, 18))
            out.append("     Reference:   %s" % finding.reference)

    counts, worst, has_errors, triggered = _summary(results, fail_on)
    out.append("")
    out.append(paint("-- summary", "bold"))
    out.append(
        "   %d target(s), %d finding(s): %s"
        % (
            len(results),
            sum(counts.values()),
            ", ".join(
                "%d %s" % (counts[s], s) for s in reversed(engine.SEVERITIES) if counts[s]
            )
            or "none",
        )
    )
    if has_errors:
        out.append("   %s some targets could not be probed" % paint("warning:", "medium"))
    out.append(
        "   threshold --fail-on %s: %s"
        % (fail_on, "TRIPPED" if triggered else "not tripped")
    )
    out.append("")
    out.append(paint("   Reference: CORS security audit checklist - %s" % ref("audit_checklist"), "dim"))
    out.append("")
    return "\n".join(out)


def _wrap(text, indent, width=78):
    words = text.split()
    lines = []
    current = ""
    for word in words:
        if current and len(current) + 1 + len(word) > width - indent:
            lines.append(current)
            current = word
        else:
            current = (current + " " + word).strip()
    if current:
        lines.append(current)
    pad = "\n" + " " * indent
    return pad.join(lines)


def _summary(results, fail_on):
    counts = dict((s, 0) for s in engine.SEVERITIES)
    worst = None
    for result in results:
        for finding in result.findings:
            counts[finding.severity] += 1
            if worst is None or engine.severity_rank(finding.severity) > engine.severity_rank(worst):
                worst = finding.severity
    has_errors = any(r.error for r in results)
    triggered = worst is not None and engine.at_or_above(worst, fail_on)
    return counts, worst, has_errors, triggered


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def render_json(results, fail_on="high", include_probes=False):
    counts, worst, has_errors, triggered = _summary(results, fail_on)
    document = {
        "tool": TOOL_NAME,
        "version": __version__,
        "generated_at": _timestamp(),
        "fail_on": fail_on,
        "summary": {
            "targets": len(results),
            "findings": sum(counts.values()),
            "by_severity": counts,
            "highest_severity": worst,
            "threshold_tripped": triggered,
            "targets_with_errors": sum(1 for r in results if r.error),
        },
        "results": [r.as_dict(include_probes=include_probes) for r in results],
    }
    return json.dumps(document, indent=2, sort_keys=False)


# ---------------------------------------------------------------------------
# SARIF 2.1.0
# ---------------------------------------------------------------------------

_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

_SARIF_RANK = {"critical": 10.0, "high": 8.0, "medium": 5.0, "low": 3.0, "info": 1.0}


def render_sarif(results, fail_on="high"):
    catalogue = engine.rule_catalogue()
    used = []
    for result in results:
        for finding in result.findings:
            if finding.id not in used:
                used.append(finding.id)

    rules = []
    rule_index = {}
    for rid in used:
        meta = catalogue.get(rid, {})
        rule_index[rid] = len(rules)
        rules.append(
            {
                "id": rid,
                "name": _camel(rid),
                "shortDescription": {"text": meta.get("title", rid)},
                "fullDescription": {"text": meta.get("why", "")},
                "help": {
                    "text": "%s\n\nRemediation: %s\n\nReference: %s"
                    % (
                        meta.get("why", ""),
                        meta.get("remediation", ""),
                        meta.get("reference", ""),
                    ),
                    "markdown": "%s\n\n**Remediation:** %s\n\n[Reference](%s)"
                    % (
                        meta.get("why", ""),
                        meta.get("remediation", ""),
                        meta.get("reference", ""),
                    ),
                },
                "helpUri": meta.get("reference", TOOL_URL),
                "properties": {"tags": ["security", "cors"]},
            }
        )

    sarif_results = []
    for result in results:
        for finding in result.findings:
            evidence = "; ".join("%s: %s" % (k, v) for k, v in finding.response_headers)
            sarif_results.append(
                {
                    "ruleId": finding.id,
                    "ruleIndex": rule_index[finding.id],
                    "level": _SARIF_LEVEL[finding.severity],
                    "rank": _SARIF_RANK[finding.severity],
                    "message": {
                        "text": "%s (%s). Origin sent: %s. Response headers: %s"
                        % (
                            finding.title,
                            finding.severity,
                            finding.origin_sent
                            if finding.origin_sent is not None
                            else "(none)",
                            evidence or "(none)",
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.target},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                    "partialFingerprints": {
                        "corsFinding/v1": "%s:%s" % (finding.target, finding.id)
                    },
                    "properties": {
                        "severity": finding.severity,
                        "originSent": finding.origin_sent,
                        "responseStatus": finding.response_status,
                    },
                }
            )

    document = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": __version__,
                        "informationUri": TOOL_URL,
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": _timestamp(),
                        "properties": {"failOn": fail_on},
                    }
                ],
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(document, indent=2)


def _camel(rule_id):
    parts = [p for p in rule_id.replace("_", "-").split("-") if p]
    return "".join(p[:1].upper() + p[1:] for p in parts)


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------

_MARK = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}


def render_markdown(results, fail_on="high"):
    counts, worst, has_errors, triggered = _summary(results, fail_on)
    out = ["## CORS misconfiguration scan", ""]
    out.append(
        "Scanned **%d** target(s) and found **%d** finding(s). Highest severity: **%s**."
        % (len(results), sum(counts.values()), worst or "none")
    )
    out.append("")
    out.append("| Severity | Count |")
    out.append("| --- | ---: |")
    for severity in reversed(engine.SEVERITIES):
        if counts[severity]:
            out.append("| %s | %d |" % (_MARK[severity], counts[severity]))
    out.append("")

    for result in results:
        out.append("### `%s`" % result.target)
        out.append("")
        if result.error:
            out.append("Not reachable: `%s`" % result.error)
            out.append("")
            continue
        if not result.findings:
            out.append("No CORS misconfigurations detected by this probe suite.")
            out.append("")
            continue
        for finding in result.findings:
            out.append(
                "<details><summary><strong>%s</strong> - %s (<code>%s</code>)</summary>"
                % (_MARK[finding.severity], finding.title, finding.id)
            )
            out.append("")
            out.append("```http")
            out.extend(finding.evidence_lines())
            out.append("```")
            out.append("")
            out.append("**Why it matters.** %s" % finding.why)
            out.append("")
            out.append("**Remediation.** %s" % finding.remediation)
            out.append("")
            if finding.note:
                out.append("**Note.** %s" % finding.note)
                out.append("")
            out.append("[Reference: %s](%s)" % (finding.title, finding.reference))
            out.append("")
            out.append("</details>")
            out.append("")

    out.append(
        "Threshold `--fail-on %s`: **%s**."
        % (fail_on, "tripped" if triggered else "not tripped")
    )
    if has_errors:
        out.append("")
        out.append("Some targets could not be probed; see the per-target sections above.")
    out.append("")
    out.append(
        "Background: [CORS security audit checklist](%s)." % ref("audit_checklist")
    )
    return "\n".join(out)

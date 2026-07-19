"""Finding model, severity rubric and the analysis engine.

The engine is pure: it takes a target URL plus a list of ``(ProbeOrigin,
Response)`` pairs and returns findings. It performs no I/O, which is what
makes the whole severity model unit-testable against synthetic responses.
"""

from .references import ref

SEVERITIES = ("info", "low", "medium", "high", "critical")
_RANK = dict((name, i) for i, name in enumerate(SEVERITIES))

ACAO = "Access-Control-Allow-Origin"
ACAC = "Access-Control-Allow-Credentials"


def severity_rank(name):
    """Numeric rank of a severity name (info=0 ... critical=4)."""
    try:
        return _RANK[name]
    except KeyError:
        raise ValueError(
            "unknown severity %r (expected one of %s)" % (name, ", ".join(SEVERITIES))
        )


def at_or_above(name, threshold):
    return severity_rank(name) >= severity_rank(threshold)


class Finding(object):
    """A single reported issue."""

    __slots__ = (
        "id",
        "severity",
        "title",
        "target",
        "origin_sent",
        "response_status",
        "response_headers",
        "why",
        "remediation",
        "reference",
        "note",
    )

    def __init__(
        self,
        id,
        severity,
        title,
        target,
        origin_sent,
        response_status,
        response_headers,
        why,
        remediation,
        reference,
        note=None,
    ):
        severity_rank(severity)  # validate
        self.id = id
        self.severity = severity
        self.title = title
        self.target = target
        self.origin_sent = origin_sent
        self.response_status = response_status
        self.response_headers = list(response_headers or [])
        self.why = why
        self.remediation = remediation
        self.reference = reference
        self.note = note

    def evidence_lines(self):
        """Human-readable evidence block: what was sent, what came back."""
        sent = self.origin_sent if self.origin_sent is not None else "(no Origin header)"
        lines = ["Request:  Origin: %s" % sent]
        if self.response_status is not None:
            lines.append("Response: HTTP %s" % self.response_status)
        if self.response_headers:
            for name, value in self.response_headers:
                lines.append("          %s: %s" % (name, value))
        else:
            lines.append("          (no CORS response headers)")
        return lines

    def as_dict(self):
        return {
            "id": self.id,
            "severity": self.severity,
            "title": self.title,
            "target": self.target,
            "origin_sent": self.origin_sent,
            "evidence": {
                "request_origin": self.origin_sent,
                "response_status": self.response_status,
                "response_headers": [list(h) for h in self.response_headers],
            },
            "why_it_matters": self.why,
            "remediation": self.remediation,
            "reference": self.reference,
            "note": self.note,
        }

    def __repr__(self):  # pragma: no cover - debugging aid
        return "<Finding %s %s %s>" % (self.severity, self.id, self.target)


# ---------------------------------------------------------------------------
# Rule table
# ---------------------------------------------------------------------------
#
# ``creds`` / ``no_creds`` are the severities awarded when the probe origin is
# reflected *with* and *without* Access-Control-Allow-Credentials: true.
# Rationale for each pairing is documented in the README severity rubric.

RULES = {
    "reflect-arbitrary": {
        "title": "Arbitrary origin reflected in Access-Control-Allow-Origin",
        "creds": "critical",
        "no_creds": "medium",
        "why": (
            "The server echoes whatever Origin it is given. Any web page on the "
            "internet can therefore read this endpoint's responses from a "
            "victim's browser. With Access-Control-Allow-Credentials: true the "
            "read happens with the victim's cookies attached, which turns every "
            "authenticated response into attacker-readable data."
        ),
        "remediation": (
            "Do not echo the request Origin. Compare it against an explicit "
            "allowlist of exact origin strings and emit Access-Control-Allow-"
            "Origin only on an exact match; omit the header entirely otherwise."
        ),
        "reference": ref("reflection_vs_wildcard"),
    },
    "null-origin": {
        "title": "The 'null' origin is trusted",
        "creds": "critical",
        "no_creds": "medium",
        "why": (
            "'null' is the origin of sandboxed iframes, cross-origin redirects, "
            "file:// documents and some privacy modes. It is not a name anybody "
            "owns, so any attacker can obtain it: a sandboxed iframe on an "
            "attacker page sends Origin: null and inherits this trust."
        ),
        "remediation": (
            "Remove 'null' from the allowlist. There is no deployment in which "
            "trusting 'null' is safer than the alternative of naming the real "
            "origins you intend to serve."
        ),
        "reference": ref("origin_matching"),
    },
    "suffix-trap": {
        "title": "Allowlist matched by suffix: attacker domain accepted",
        "creds": "critical",
        "no_creds": "medium",
        "why": (
            "An origin whose host merely *starts with* the target domain was "
            "accepted, which is the signature of a startswith()/prefix check. "
            "Registering that name is trivial, so the allowlist is effectively "
            "open."
        ),
        "remediation": (
            "Replace substring matching with exact string equality against a "
            "list of complete origins (scheme, host and port)."
        ),
        "reference": ref("dynamic_allowlist"),
    },
    "prefix-trap": {
        "title": "Allowlist matched by suffix: attacker-controlled prefix accepted",
        "creds": "critical",
        "no_creds": "medium",
        "why": (
            "An origin ending in the target domain but with an attacker-chosen "
            "prefix was accepted. This is the signature of an endswith() or "
            "'in' check, and an attacker can register a matching name."
        ),
        "remediation": (
            "Match complete origins with equality. If subdomains genuinely need "
            "access, parse the host and require a literal '.' before the "
            "registrable domain rather than testing endswith()."
        ),
        "reference": ref("dynamic_allowlist"),
    },
    "startswith-trap": {
        "title": "Allowlist matched by prefix: extended domain accepted",
        "creds": "critical",
        "no_creds": "medium",
        "why": (
            "The target domain with extra characters appended was accepted, so "
            "the check only inspects the beginning of the origin string. Any "
            "domain that starts with the same characters is trusted."
        ),
        "remediation": (
            "Compare the whole origin, not a prefix of it. Anchor any regex at "
            "both ends (^...$) and escape dots."
        ),
        "reference": ref("same_origin_eval"),
    },
    "unescaped-dot": {
        "title": "Unescaped dot in origin allowlist regex",
        "creds": "critical",
        "no_creds": "medium",
        "why": (
            "An origin identical to the target except that a '.' was replaced "
            "by another character was accepted. In a regex an unescaped '.' "
            "matches any character, so a pattern for api.example.com also "
            "matches apiXexample.com, which an attacker can register."
        ),
        "remediation": (
            "Escape the dots (\\.) and anchor the pattern, or drop the regex "
            "and use exact string comparison against an allowlist."
        ),
        "reference": ref("dynamic_allowlist"),
    },
    "special-char-origin": {
        "title": "Origin containing an unusual character accepted",
        "creds": "critical",
        "no_creds": "medium",
        "why": (
            "An origin built from the target domain plus a character that some "
            "parsers strip or normalise (here an underscore before an attacker "
            "domain) was accepted. Parser disagreement between your validator "
            "and the browser is enough to defeat the allowlist."
        ),
        "remediation": (
            "Validate the origin as an opaque string with exact comparison. Do "
            "not normalise, lowercase-and-strip, or 'clean up' the value before "
            "matching."
        ),
        "reference": ref("origin_matching"),
    },
    "subdomain-wildcard": {
        "title": "Any subdomain of the target domain is trusted",
        "creds": "high",
        "no_creds": "low",
        "why": (
            "A randomly named subdomain was accepted, so the allowlist is "
            "effectively *.your-domain. Every subdomain becomes part of this "
            "API's attack surface: one dangling DNS record, one takeover of a "
            "marketing host, or one XSS on any subdomain pivots straight into "
            "authenticated API reads."
        ),
        "remediation": (
            "Name the specific subdomains that need access. If a wildcard is "
            "unavoidable, audit DNS for dangling records and keep credentialed "
            "endpoints off the wildcard."
        ),
        "reference": ref("subdomain_credentials"),
    },
    "scheme-downgrade": {
        "title": "Plaintext http:// origin trusted by an https endpoint",
        "creds": "high",
        "no_creds": "low",
        "why": (
            "The same host over http:// is a different origin, and anything on "
            "the network path can control what that origin serves. Trusting it "
            "hands a network attacker a foothold into an otherwise TLS-"
            "protected API."
        ),
        "remediation": (
            "Allow https origins only. Include the scheme in the comparison "
            "instead of matching on hostname alone."
        ),
        "reference": ref("same_origin_eval"),
    },
    "port-confusion": {
        "title": "Target domain on an arbitrary port is trusted",
        "creds": "medium",
        "no_creds": "info",
        "why": (
            "Port is part of the origin tuple, so host:1337 is a distinct "
            "origin from host:443. Accepting any port means a low-privilege "
            "service, a dev server, or anything an attacker can get listening "
            "on the host inherits API access."
        ),
        "remediation": (
            "Compare the full origin string including the port. Do not strip "
            "the port before matching."
        ),
        "reference": ref("localhost_origins"),
    },
}

#: Rules that are derived from the whole probe set rather than one reflection.
DERIVED_RULES = {
    "wildcard-with-credentials": {
        "title": "Access-Control-Allow-Origin: * sent together with credentials",
        "why": (
            "The response advertises a wildcard origin *and* "
            "Access-Control-Allow-Credentials: true. Browsers reject this "
            "combination outright, so it is not directly exploitable from a "
            "browser; what it tells you is that the CORS layer is emitting "
            "header combinations nobody validated. Non-browser clients, "
            "gateways and SDKs that read these headers without enforcing the "
            "browser rule may still treat the endpoint as credential-shareable."
        ),
        "remediation": (
            "Decide which model you want. For public unauthenticated data keep "
            "'*' and drop Access-Control-Allow-Credentials. For credentialed "
            "access, echo one exact allowlisted origin and add Vary: Origin."
        ),
        "reference": ref("acac"),
    },
    "wildcard-acao": {
        "title": "Access-Control-Allow-Origin: * on this endpoint",
        "why": (
            "Any origin can read this endpoint's responses without credentials. "
            "That is intended for genuinely public data, and a finding only "
            "because it is worth confirming the data really is public: "
            "IP-allowlisted internal APIs and anything that varies its response "
            "by network position should not be wildcard-readable."
        ),
        "remediation": (
            "Confirm the response contains nothing that depends on who is "
            "asking. If it does, replace '*' with an exact-match allowlist."
        ),
        "reference": ref("wildcard_risks"),
    },
    "vary-origin-missing": {
        "title": "Dynamic Access-Control-Allow-Origin without Vary: Origin",
        "why": (
            "The ACAO value is computed from the request Origin, but the "
            "response does not vary on it. Any shared cache in front of this "
            "endpoint - CDN, reverse proxy, corporate proxy - can store the "
            "response for one origin and serve it to another, either leaking "
            "cross-origin access or breaking legitimate clients at random."
        ),
        "remediation": (
            "Add 'Vary: Origin' to every response whose CORS headers depend on "
            "the request Origin, including error responses and preflights."
        ),
        "reference": ref("vary_origin"),
    },
    "acao-duplicate": {
        "title": "Multiple Access-Control-Allow-Origin headers in one response",
        "why": (
            "Two layers are both writing CORS headers - typically an "
            "application framework and a reverse proxy or CDN. Browsers treat "
            "a duplicated ACAO as invalid and fail the request, so this breaks "
            "legitimate cross-origin clients, and it means neither layer's "
            "allowlist is authoritative."
        ),
        "remediation": (
            "Emit CORS headers from exactly one layer. Strip or overwrite the "
            "header at the proxy, or disable CORS handling in the application."
        ),
        "reference": ref("duplicate_acao"),
    },
    "credentials-enabled": {
        "title": "Endpoint allows credentialed cross-origin requests",
        "why": (
            "Access-Control-Allow-Credentials: true means cross-origin reads "
            "carry cookies and are performed as the logged-in user. This is "
            "context, not a defect - but it raises the impact of every "
            "allowlist weakness on this endpoint, so the origin check here "
            "deserves review."
        ),
        "remediation": (
            "Keep the allowlist for this endpoint exact and short, and confirm "
            "every origin on it is one you still control."
        ),
        "reference": ref("credentials"),
    },
}


def _acao_values(response):
    return [v.strip() for v in response.get_all(ACAO)]


def _acac_true(response):
    return any(v.strip().lower() == "true" for v in response.get_all(ACAC))


def _cors_headers(response):
    """Only the headers that matter as evidence, order preserved."""
    keep = []
    for name, value in response.headers:
        low = name.lower()
        if low.startswith("access-control-") or low in ("vary", "timing-allow-origin"):
            keep.append((name, value))
    return keep


def _origins_equal(sent, got):
    """Compare a sent Origin with an ACAO value.

    Comparison is case-insensitive because servers frequently lowercase the
    value they echo, and a trailing slash is tolerated because some frameworks
    add one - both still constitute reflection.
    """
    if sent is None or got is None:
        return False
    return sent.strip().lower().rstrip("/") == got.strip().lower().rstrip("/")


def analyse(target, probe_results):
    """Return the findings for one target.

    ``probe_results`` is an iterable of ``(ProbeOrigin, Response)`` pairs.
    Transport failures are ignored here; the scanner reports them separately.
    """
    results = [(p, r) for p, r in probe_results if r is not None and r.ok]
    findings = []
    seen = set()

    def add(finding):
        if finding.id in seen:
            return
        seen.add(finding.id)
        findings.append(finding)

    any_wildcard = None
    any_wildcard_creds = None
    reflecting = []  # probes whose exact origin came back
    creds_anywhere = None
    duplicate = None

    for probe, response in results:
        values = _acao_values(response)
        creds = _acac_true(response)
        if len(values) > 1 and duplicate is None:
            duplicate = (probe, response)
        if creds and creds_anywhere is None:
            creds_anywhere = (probe, response)
        for value in values:
            if value == "*":
                if creds and any_wildcard_creds is None:
                    any_wildcard_creds = (probe, response)
                elif any_wildcard is None:
                    any_wildcard = (probe, response)
            elif probe.origin is not None and _origins_equal(probe.origin, value):
                reflecting.append((probe, response, creds))

    # --- reflection-driven rules -------------------------------------------
    for probe, response, creds in reflecting:
        rule = RULES.get(probe.probe_id)
        if rule is None:
            continue
        severity = rule["creds"] if creds else rule["no_creds"]
        note = None
        if not creds:
            note = (
                "Access-Control-Allow-Credentials is not true here, so an "
                "attacker reads this endpoint unauthenticated. Severity would "
                "rise to %s if credentials were enabled." % rule["creds"]
            )
        add(
            Finding(
                id=probe.probe_id,
                severity=severity,
                title=rule["title"],
                target=target,
                origin_sent=probe.origin,
                response_status=response.status,
                response_headers=_cors_headers(response),
                why=rule["why"],
                remediation=rule["remediation"],
                reference=rule["reference"],
                note=note,
            )
        )

    # --- wildcard ----------------------------------------------------------
    if any_wildcard_creds is not None:
        probe, response = any_wildcard_creds
        rule = DERIVED_RULES["wildcard-with-credentials"]
        add(
            Finding(
                id="wildcard-with-credentials",
                severity="high",
                title=rule["title"],
                target=target,
                origin_sent=probe.origin,
                response_status=response.status,
                response_headers=_cors_headers(response),
                why=rule["why"],
                remediation=rule["remediation"],
                reference=rule["reference"],
                note=(
                    "Graded high rather than critical on purpose: no browser "
                    "will honour '*' with credentials, so this is a strong "
                    "misconfiguration signal and a risk to non-browser "
                    "consumers, not a live browser exploit."
                ),
            )
        )
    elif any_wildcard is not None:
        probe, response = any_wildcard
        rule = DERIVED_RULES["wildcard-acao"]
        add(
            Finding(
                id="wildcard-acao",
                severity="info",
                title=rule["title"],
                target=target,
                origin_sent=probe.origin,
                response_status=response.status,
                response_headers=_cors_headers(response),
                why=rule["why"],
                remediation=rule["remediation"],
                reference=rule["reference"],
            )
        )

    # --- Vary: Origin ------------------------------------------------------
    if reflecting:
        probe, response, creds = reflecting[0]
        vary = ", ".join(response.get_all("Vary")).lower()
        varies_on_origin = "origin" in [v.strip() for v in vary.split(",")] or vary.strip() == "*"
        if not varies_on_origin:
            rule = DERIVED_RULES["vary-origin-missing"]
            add(
                Finding(
                    id="vary-origin-missing",
                    severity="medium" if creds else "low",
                    title=rule["title"],
                    target=target,
                    origin_sent=probe.origin,
                    response_status=response.status,
                    response_headers=_cors_headers(response),
                    why=rule["why"],
                    remediation=rule["remediation"],
                    reference=rule["reference"],
                )
            )

    # --- duplicate ACAO ----------------------------------------------------
    if duplicate is not None:
        probe, response = duplicate
        rule = DERIVED_RULES["acao-duplicate"]
        add(
            Finding(
                id="acao-duplicate",
                severity="low",
                title=rule["title"],
                target=target,
                origin_sent=probe.origin,
                response_status=response.status,
                response_headers=_cors_headers(response),
                why=rule["why"],
                remediation=rule["remediation"],
                reference=rule["reference"],
            )
        )

    # --- credentials context ----------------------------------------------
    if creds_anywhere is not None:
        probe, response = creds_anywhere
        rule = DERIVED_RULES["credentials-enabled"]
        add(
            Finding(
                id="credentials-enabled",
                severity="info",
                title=rule["title"],
                target=target,
                origin_sent=probe.origin,
                response_status=response.status,
                response_headers=_cors_headers(response),
                why=rule["why"],
                remediation=rule["remediation"],
                reference=rule["reference"],
            )
        )

    findings.sort(key=lambda f: (-severity_rank(f.severity), f.id))
    return findings


def rule_catalogue():
    """Every rule id with its title and reference, for SARIF and --list-rules."""
    out = {}
    for rid, rule in RULES.items():
        out[rid] = {
            "title": rule["title"],
            "why": rule["why"],
            "remediation": rule["remediation"],
            "reference": rule["reference"],
            "severities": {
                "with_credentials": rule["creds"],
                "without_credentials": rule["no_creds"],
            },
        }
    fixed = {
        "wildcard-with-credentials": "high",
        "wildcard-acao": "info",
        "vary-origin-missing": "medium",
        "acao-duplicate": "low",
        "credentials-enabled": "info",
    }
    for rid, rule in DERIVED_RULES.items():
        out[rid] = {
            "title": rule["title"],
            "why": rule["why"],
            "remediation": rule["remediation"],
            "reference": rule["reference"],
            "severities": {"fixed": fixed[rid]},
        }
    return out

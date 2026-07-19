"""Unit tests for the severity model and finding engine, using synthetic
responses only. No network access.
"""

import unittest

from cors_scanner import engine
from cors_scanner.http_client import Response
from cors_scanner.origins import ProbeOrigin

TARGET = "https://api.example.com/v1/me"


def response(headers, status=200):
    return Response(TARGET, status=status, headers=headers)


def probe(probe_id, origin):
    return ProbeOrigin(probe_id, origin, probe_id)


def reflect(probe_id, origin, credentials=False, vary=True, extra=None):
    headers = [("Content-Type", "application/json"), ("Access-Control-Allow-Origin", origin)]
    if credentials:
        headers.append(("Access-Control-Allow-Credentials", "true"))
    if vary:
        headers.append(("Vary", "Origin"))
    headers.extend(extra or [])
    return (probe(probe_id, origin), response(headers))


def ids(findings):
    return set(f.id for f in findings)


def by_id(findings):
    return dict((f.id, f) for f in findings)


class SeverityHelpersTests(unittest.TestCase):
    def test_rank_ordering(self):
        ranks = [engine.severity_rank(s) for s in engine.SEVERITIES]
        self.assertEqual(ranks, sorted(ranks))

    def test_unknown_severity_raises(self):
        with self.assertRaises(ValueError):
            engine.severity_rank("catastrophic")

    def test_at_or_above(self):
        self.assertTrue(engine.at_or_above("critical", "high"))
        self.assertTrue(engine.at_or_above("high", "high"))
        self.assertFalse(engine.at_or_above("medium", "high"))


class ReflectionSeverityTests(unittest.TestCase):
    def test_arbitrary_reflection_with_credentials_is_critical(self):
        origin = "https://abc123.example.net"
        findings = engine.analyse(TARGET, [reflect("reflect-arbitrary", origin, credentials=True)])
        found = by_id(findings)["reflect-arbitrary"]
        self.assertEqual(found.severity, "critical")
        self.assertEqual(found.origin_sent, origin)

    def test_arbitrary_reflection_without_credentials_is_medium(self):
        findings = engine.analyse(
            TARGET, [reflect("reflect-arbitrary", "https://abc123.example.net")]
        )
        found = by_id(findings)["reflect-arbitrary"]
        self.assertEqual(found.severity, "medium")
        self.assertIn("credentials were enabled", found.note)

    def test_null_origin_grading(self):
        with_creds = engine.analyse(TARGET, [reflect("null-origin", "null", credentials=True)])
        without = engine.analyse(TARGET, [reflect("null-origin", "null")])
        self.assertEqual(by_id(with_creds)["null-origin"].severity, "critical")
        self.assertEqual(by_id(without)["null-origin"].severity, "medium")

    def test_subdomain_wildcard_grading(self):
        origin = "https://x9.api.example.com"
        with_creds = engine.analyse(
            TARGET, [reflect("subdomain-wildcard", origin, credentials=True)]
        )
        without = engine.analyse(TARGET, [reflect("subdomain-wildcard", origin)])
        self.assertEqual(by_id(with_creds)["subdomain-wildcard"].severity, "high")
        self.assertEqual(by_id(without)["subdomain-wildcard"].severity, "low")

    def test_scheme_downgrade_grading(self):
        origin = "http://api.example.com"
        with_creds = engine.analyse(
            TARGET, [reflect("scheme-downgrade", origin, credentials=True)]
        )
        self.assertEqual(by_id(with_creds)["scheme-downgrade"].severity, "high")
        without = engine.analyse(TARGET, [reflect("scheme-downgrade", origin)])
        self.assertEqual(by_id(without)["scheme-downgrade"].severity, "low")

    def test_port_confusion_grading(self):
        origin = "https://api.example.com:1337"
        with_creds = engine.analyse(
            TARGET, [reflect("port-confusion", origin, credentials=True)]
        )
        without = engine.analyse(TARGET, [reflect("port-confusion", origin)])
        self.assertEqual(by_id(with_creds)["port-confusion"].severity, "medium")
        self.assertEqual(by_id(without)["port-confusion"].severity, "info")

    def test_allowlist_bug_probes_all_grade_critical_with_credentials(self):
        for probe_id, origin in [
            ("suffix-trap", "https://api.example.com.attacker.tld"),
            ("prefix-trap", "https://attacker-api.example.com"),
            ("startswith-trap", "https://api.example.comevil.com"),
            ("unescaped-dot", "https://apixexample.com"),
            ("special-char-origin", "https://api.example.com_.attacker.tld"),
        ]:
            findings = engine.analyse(TARGET, [reflect(probe_id, origin, credentials=True)])
            self.assertEqual(by_id(findings)[probe_id].severity, "critical", probe_id)

    def test_no_reflection_produces_no_finding(self):
        pair = (
            probe("reflect-arbitrary", "https://abc.example.net"),
            response(
                [
                    ("Access-Control-Allow-Origin", "https://app.example.com"),
                    ("Vary", "Origin"),
                ]
            ),
        )
        self.assertEqual(engine.analyse(TARGET, [pair]), [])

    def test_reflection_match_is_case_insensitive(self):
        pair = (
            probe("reflect-arbitrary", "https://ABC.example.net"),
            response([("Access-Control-Allow-Origin", "https://abc.example.net")]),
        )
        self.assertIn("reflect-arbitrary", ids(engine.analyse(TARGET, [pair])))


class WildcardTests(unittest.TestCase):
    def test_wildcard_alone_is_info(self):
        pair = (
            probe("reflect-arbitrary", "https://abc.example.net"),
            response([("Access-Control-Allow-Origin", "*")]),
        )
        findings = by_id(engine.analyse(TARGET, [pair]))
        self.assertEqual(findings["wildcard-acao"].severity, "info")
        self.assertNotIn("wildcard-with-credentials", findings)

    def test_wildcard_with_credentials_is_high_and_explains_why_not_critical(self):
        pair = (
            probe("reflect-arbitrary", "https://abc.example.net"),
            response(
                [
                    ("Access-Control-Allow-Origin", "*"),
                    ("Access-Control-Allow-Credentials", "true"),
                ]
            ),
        )
        findings = by_id(engine.analyse(TARGET, [pair]))
        wildcard = findings["wildcard-with-credentials"]
        self.assertEqual(wildcard.severity, "high")
        self.assertIn("no browser will honour", wildcard.note.lower())
        self.assertNotIn("wildcard-acao", findings)

    def test_wildcard_is_not_treated_as_reflection(self):
        pair = (
            probe("suffix-trap", "https://api.example.com.attacker.tld"),
            response([("Access-Control-Allow-Origin", "*")]),
        )
        self.assertNotIn("suffix-trap", ids(engine.analyse(TARGET, [pair])))


class VaryOriginTests(unittest.TestCase):
    def test_missing_vary_with_dynamic_acao_and_credentials_is_medium(self):
        origin = "https://abc.example.net"
        findings = by_id(
            engine.analyse(
                TARGET, [reflect("reflect-arbitrary", origin, credentials=True, vary=False)]
            )
        )
        self.assertEqual(findings["vary-origin-missing"].severity, "medium")

    def test_missing_vary_without_credentials_is_low(self):
        findings = by_id(
            engine.analyse(
                TARGET, [reflect("reflect-arbitrary", "https://abc.example.net", vary=False)]
            )
        )
        self.assertEqual(findings["vary-origin-missing"].severity, "low")

    def test_vary_present_produces_no_finding(self):
        findings = ids(
            engine.analyse(TARGET, [reflect("reflect-arbitrary", "https://abc.example.net")])
        )
        self.assertNotIn("vary-origin-missing", findings)

    def test_vary_with_other_headers_still_counts(self):
        pair = (
            probe("reflect-arbitrary", "https://abc.example.net"),
            response(
                [
                    ("Access-Control-Allow-Origin", "https://abc.example.net"),
                    ("Vary", "Accept-Encoding, Origin"),
                ]
            ),
        )
        self.assertNotIn("vary-origin-missing", ids(engine.analyse(TARGET, [pair])))

    def test_static_acao_without_vary_is_not_flagged(self):
        pair = (
            probe("reflect-arbitrary", "https://abc.example.net"),
            response([("Access-Control-Allow-Origin", "https://app.example.com")]),
        )
        self.assertNotIn("vary-origin-missing", ids(engine.analyse(TARGET, [pair])))


class MiscRuleTests(unittest.TestCase):
    def test_duplicate_acao_is_reported(self):
        pair = (
            probe("baseline", None),
            response(
                [
                    ("Access-Control-Allow-Origin", "https://app.example.com"),
                    ("Access-Control-Allow-Origin", "*"),
                ]
            ),
        )
        findings = by_id(engine.analyse(TARGET, [pair]))
        self.assertEqual(findings["acao-duplicate"].severity, "low")

    def test_credentials_context_finding(self):
        findings = by_id(
            engine.analyse(TARGET, [reflect("reflect-arbitrary", "https://a.example.net", credentials=True)])
        )
        self.assertEqual(findings["credentials-enabled"].severity, "info")

    def test_failed_responses_are_ignored(self):
        pair = (probe("reflect-arbitrary", "https://a.example.net"), Response(TARGET, error="boom"))
        self.assertEqual(engine.analyse(TARGET, [pair]), [])

    def test_findings_are_sorted_by_descending_severity(self):
        pairs = [
            reflect("reflect-arbitrary", "https://a.example.net", credentials=True),
            reflect("port-confusion", "https://api.example.com:1337"),
        ]
        findings = engine.analyse(TARGET, pairs)
        ranks = [engine.severity_rank(f.severity) for f in findings]
        self.assertEqual(ranks, sorted(ranks, reverse=True))

    def test_findings_are_deduplicated_per_rule(self):
        origin = "https://a.example.net"
        pairs = [
            reflect("reflect-arbitrary", origin, credentials=True),
            reflect("reflect-arbitrary", origin, credentials=True),
        ]
        found = [f for f in engine.analyse(TARGET, pairs) if f.id == "reflect-arbitrary"]
        self.assertEqual(len(found), 1)

    def test_every_finding_carries_full_metadata(self):
        pairs = [
            reflect("reflect-arbitrary", "https://a.example.net", credentials=True, vary=False),
            reflect("null-origin", "null", credentials=True, vary=False),
        ]
        for finding in engine.analyse(TARGET, pairs):
            self.assertTrue(finding.title)
            self.assertTrue(finding.why)
            self.assertTrue(finding.remediation)
            self.assertTrue(finding.reference.startswith("https://www.cross-origin.com/"))
            self.assertTrue(finding.reference.endswith("/"))
            self.assertIn(finding.severity, engine.SEVERITIES)
            self.assertTrue(finding.evidence_lines())

    def test_evidence_only_keeps_relevant_headers(self):
        pair = reflect(
            "reflect-arbitrary",
            "https://a.example.net",
            extra=[("Set-Cookie", "session=secret")],
        )
        finding = by_id(engine.analyse(TARGET, [pair]))["reflect-arbitrary"]
        joined = " ".join("%s: %s" % h for h in finding.response_headers)
        self.assertNotIn("Set-Cookie", joined)
        self.assertIn("Access-Control-Allow-Origin", joined)

    def test_rule_catalogue_covers_every_rule_id(self):
        catalogue = engine.rule_catalogue()
        for rid in list(engine.RULES) + list(engine.DERIVED_RULES):
            self.assertIn(rid, catalogue)
            self.assertTrue(catalogue[rid]["reference"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

"""End-to-end tests against a local http.server with deliberately vulnerable
CORS handlers.

The server binds 127.0.0.1 on an ephemeral port and only ever serves these
tests. Each path implements one specific origin-validation bug so the scanner's
output can be asserted exactly.
"""

import json
import random
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cors_scanner import report
from cors_scanner.http_client import Client
from cors_scanner.scanner import Scanner


class VulnerableHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep test output clean
        pass

    def do_GET(self):
        origin = self.headers.get("Origin")
        path = self.path.split("?", 1)[0]
        handler = getattr(self, "_route_" + path.strip("/").replace("-", "_"), None)
        if handler is None:
            self._respond([])
            return
        handler(origin)

    do_OPTIONS = do_GET

    # -- routes ---------------------------------------------------------
    def _route_safe(self, origin):
        """Correct configuration: one exact origin, credentials, Vary."""
        headers = [("Vary", "Origin")]
        if origin == "https://app.example.com":
            headers.append(("Access-Control-Allow-Origin", origin))
            headers.append(("Access-Control-Allow-Credentials", "true"))
        self._respond(headers)

    def _route_reflect_any(self, origin):
        """Echoes any Origin with credentials and no Vary. Maximally broken."""
        headers = []
        if origin:
            headers.append(("Access-Control-Allow-Origin", origin))
            headers.append(("Access-Control-Allow-Credentials", "true"))
        self._respond(headers)

    def _route_reflect_no_creds(self, origin):
        """Echoes any Origin but never allows credentials."""
        headers = [("Vary", "Origin")]
        if origin:
            headers.append(("Access-Control-Allow-Origin", origin))
        self._respond(headers)

    def _route_wildcard_creds(self, origin):
        self._respond(
            [
                ("Access-Control-Allow-Origin", "*"),
                ("Access-Control-Allow-Credentials", "true"),
            ]
        )

    def _route_wildcard(self, origin):
        self._respond([("Access-Control-Allow-Origin", "*")])

    def _route_null_only(self, origin):
        headers = [("Vary", "Origin")]
        if origin == "null":
            headers.append(("Access-Control-Allow-Origin", "null"))
        self._respond(headers)

    def _route_endswith_bug(self, origin):
        """The classic `origin.endswith(DOMAIN)` allowlist."""
        headers = [("Vary", "Origin")]
        if origin and origin.endswith("127.0.0.1"):
            headers.append(("Access-Control-Allow-Origin", origin))
            headers.append(("Access-Control-Allow-Credentials", "true"))
        self._respond(headers)

    def _route_startswith_bug(self, origin):
        """The classic `origin.startswith('https://' + DOMAIN)` allowlist."""
        headers = [("Vary", "Origin")]
        if origin and origin.startswith("https://127.0.0.1"):
            headers.append(("Access-Control-Allow-Origin", origin))
        self._respond(headers)

    def _route_duplicate(self, origin):
        self._respond(
            [
                ("Access-Control-Allow-Origin", "https://app.example.com"),
                ("Access-Control-Allow-Origin", "*"),
                ("Vary", "Origin"),
            ]
        )

    def _route_no_cors(self, origin):
        self._respond([])

    # -- plumbing -------------------------------------------------------
    def _respond(self, headers, status=200):
        body = b'{"ok":true}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)


class LiveServerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableHandler)
        cls.port = cls.server.server_address[1]
        cls.base = "http://127.0.0.1:%d" % cls.port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def scan(self, path, **kwargs):
        scanner = Scanner(
            client=Client(timeout=5, retries=0),
            concurrency=1,
            rand=random.Random(1234),
            **kwargs
        )
        return scanner.scan_target(self.base + path)

    def ids(self, result):
        return set(f.id for f in result.findings)

    def severities(self, result):
        return dict((f.id, f.severity) for f in result.findings)


class ProbeSuiteEndToEndTests(LiveServerTestCase):
    def test_correctly_configured_endpoint_is_clean(self):
        result = self.scan("/safe")
        self.assertIsNone(result.error)
        self.assertEqual(self.ids(result), set())

    def test_endpoint_without_cors_headers_is_clean(self):
        result = self.scan("/no-cors")
        self.assertEqual(self.ids(result), set())

    def test_reflect_any_with_credentials_finds_everything(self):
        result = self.scan("/reflect-any")
        expected = {
            "reflect-arbitrary",
            "null-origin",
            "suffix-trap",
            "prefix-trap",
            "startswith-trap",
            "subdomain-wildcard",
            "port-confusion",
            "special-char-origin",
            "unescaped-dot",
            "vary-origin-missing",
            "credentials-enabled",
        }
        self.assertEqual(self.ids(result), expected)
        severities = self.severities(result)
        self.assertEqual(severities["reflect-arbitrary"], "critical")
        self.assertEqual(severities["null-origin"], "critical")
        self.assertEqual(severities["subdomain-wildcard"], "high")
        self.assertEqual(severities["port-confusion"], "medium")
        self.assertEqual(severities["vary-origin-missing"], "medium")
        # The target is plaintext http, so the downgrade probe never applies.
        self.assertNotIn("scheme-downgrade", severities)

    def test_reflection_without_credentials_is_graded_down(self):
        result = self.scan("/reflect-no-creds")
        severities = self.severities(result)
        self.assertEqual(severities["reflect-arbitrary"], "medium")
        self.assertEqual(severities["null-origin"], "medium")
        self.assertEqual(severities["subdomain-wildcard"], "low")
        self.assertNotIn("credentials-enabled", severities)
        self.assertNotIn("vary-origin-missing", severities)

    def test_wildcard_with_credentials(self):
        result = self.scan("/wildcard-creds")
        self.assertEqual(
            self.ids(result), {"wildcard-with-credentials", "credentials-enabled"}
        )
        self.assertEqual(self.severities(result)["wildcard-with-credentials"], "high")

    def test_plain_wildcard_is_informational_only(self):
        result = self.scan("/wildcard")
        self.assertEqual(self.ids(result), {"wildcard-acao"})
        self.assertEqual(self.severities(result)["wildcard-acao"], "info")

    def test_null_only_endpoint(self):
        result = self.scan("/null-only")
        self.assertEqual(self.ids(result), {"null-origin"})
        self.assertEqual(self.severities(result)["null-origin"], "medium")

    def test_endswith_allowlist_bug(self):
        result = self.scan("/endswith-bug")
        found = self.ids(result)
        self.assertIn("prefix-trap", found)
        self.assertIn("subdomain-wildcard", found)
        self.assertIn("credentials-enabled", found)
        self.assertNotIn("suffix-trap", found)
        self.assertNotIn("reflect-arbitrary", found)
        self.assertEqual(self.severities(result)["prefix-trap"], "critical")

    def test_startswith_allowlist_bug(self):
        result = self.scan("/startswith-bug")
        found = self.ids(result)
        self.assertIn("suffix-trap", found)
        self.assertIn("startswith-trap", found)
        self.assertIn("port-confusion", found)
        self.assertNotIn("prefix-trap", found)
        self.assertNotIn("reflect-arbitrary", found)
        self.assertEqual(self.severities(result)["suffix-trap"], "medium")

    def test_duplicate_acao_header(self):
        result = self.scan("/duplicate")
        self.assertIn("acao-duplicate", self.ids(result))

    def test_evidence_contains_the_exact_origin_sent(self):
        result = self.scan("/reflect-any")
        finding = [f for f in result.findings if f.id == "suffix-trap"][0]
        self.assertEqual(finding.origin_sent, "https://127.0.0.1.attacker.tld")
        evidence = "\n".join(finding.evidence_lines())
        self.assertIn("Origin: https://127.0.0.1.attacker.tld", evidence)
        self.assertIn("Access-Control-Allow-Origin: https://127.0.0.1.attacker.tld", evidence)

    def test_unreachable_target_is_reported_not_raised(self):
        scanner = Scanner(client=Client(timeout=1, retries=0), concurrency=1)
        # Port 1 on loopback: nothing listens there.
        result = scanner.scan_target("http://127.0.0.1:1/")
        self.assertIsNotNone(result.error)
        self.assertEqual(result.findings, [])

    def test_preflight_mode_also_probes_options(self):
        result = self.scan("/reflect-any", preflight=True)
        methods = set()
        for _, response in result.probes:
            methods.add(response.status)
        self.assertIn("reflect-arbitrary", self.ids(result))
        self.assertEqual(methods, {200})
        # baseline (1 request) + 9 origins x 2 requests each for this target
        self.assertGreater(len(result.probes), 10)


class ReportOutputTests(LiveServerTestCase):
    def setUp(self):
        self.results = [self.scan("/reflect-any"), self.scan("/safe")]

    def test_text_report_mentions_findings_and_reference(self):
        text = report.render_text(self.results, colour=False)
        self.assertIn("CRITICAL", text)
        self.assertIn("Remediation:", text)
        self.assertIn("https://www.cross-origin.com/", text)
        self.assertIn("TRIPPED", text)

    def test_text_report_min_severity_filters(self):
        text = report.render_text(self.results, colour=False, min_severity="high")
        self.assertNotIn("[port-confusion]", text)
        self.assertIn("[reflect-arbitrary]", text)

    def test_json_report_is_valid_and_complete(self):
        document = json.loads(report.render_json(self.results))
        self.assertEqual(document["version"].count("."), 2)
        self.assertEqual(document["summary"]["targets"], 2)
        self.assertTrue(document["summary"]["threshold_tripped"])
        self.assertEqual(document["summary"]["highest_severity"], "critical")
        first = document["results"][0]["findings"][0]
        for key in ("id", "severity", "title", "evidence", "why_it_matters", "remediation", "reference"):
            self.assertIn(key, first)

    def test_json_report_can_include_raw_probes(self):
        document = json.loads(report.render_json(self.results, include_probes=True))
        probes = document["results"][0]["probes"]
        self.assertTrue(any(p["probe_id"] == "baseline" for p in probes))
        self.assertTrue(all("response" in p for p in probes))

    def test_markdown_report_structure(self):
        text = report.render_markdown(self.results)
        self.assertTrue(text.startswith("## CORS misconfiguration scan"))
        self.assertIn("| Severity | Count |", text)
        self.assertIn("<details>", text)
        self.assertIn("](https://www.cross-origin.com/", text)


class SarifStructureTests(LiveServerTestCase):
    def setUp(self):
        self.document = json.loads(
            report.render_sarif([self.scan("/reflect-any"), self.scan("/wildcard-creds")])
        )

    def test_top_level_shape(self):
        self.assertEqual(self.document["version"], "2.1.0")
        self.assertIn("sarif-schema-2.1.0.json", self.document["$schema"])
        self.assertEqual(len(self.document["runs"]), 1)

    def test_driver_and_rules(self):
        driver = self.document["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "cors-misconfig-scanner")
        self.assertTrue(driver["informationUri"].startswith("https://"))
        self.assertTrue(driver["rules"])
        rule_ids = [r["id"] for r in driver["rules"]]
        self.assertEqual(len(rule_ids), len(set(rule_ids)))
        for rule in driver["rules"]:
            self.assertTrue(rule["shortDescription"]["text"])
            self.assertTrue(rule["fullDescription"]["text"])
            self.assertTrue(rule["help"]["text"])
            self.assertTrue(rule["helpUri"].startswith("https://"))

    def test_results_reference_valid_rule_indexes(self):
        run = self.document["runs"][0]
        rules = run["tool"]["driver"]["rules"]
        self.assertTrue(run["results"])
        for result in run["results"]:
            self.assertIn(result["level"], ("error", "warning", "note", "none"))
            index = result["ruleIndex"]
            self.assertEqual(rules[index]["id"], result["ruleId"])
            self.assertTrue(result["message"]["text"])
            location = result["locations"][0]["physicalLocation"]
            self.assertTrue(location["artifactLocation"]["uri"].startswith("http"))
            self.assertIn("corsFinding/v1", result["partialFingerprints"])

    def test_critical_findings_are_sarif_errors(self):
        run = self.document["runs"][0]
        levels = dict((r["ruleId"], r["level"]) for r in run["results"])
        self.assertEqual(levels["reflect-arbitrary"], "error")
        self.assertEqual(levels["port-confusion"], "warning")
        self.assertEqual(levels["credentials-enabled"], "note")

    def test_invocation_block(self):
        invocation = self.document["runs"][0]["invocations"][0]
        self.assertTrue(invocation["executionSuccessful"])
        self.assertTrue(invocation["endTimeUtc"].endswith("Z"))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

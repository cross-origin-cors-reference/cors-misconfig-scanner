"""Tests for target loading, the OpenAPI reader and CLI plumbing.

Nothing here touches the network: the CLI is exercised only on paths that fail
before any request is made, plus the pure --list-rules path.
"""

import io
import json
import os
import tempfile
import unittest

from cors_scanner import cli, openapi
from cors_scanner.http_client import sanitise_extra_headers


class TempFileMixin(object):
    def write_temp(self, name, content):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = os.path.join(directory.name, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        return path


class TargetsFileTests(TempFileMixin, unittest.TestCase):
    def test_reads_urls_and_ignores_comments(self):
        path = self.write_temp(
            "targets.txt",
            "# a comment\n\nhttps://a.example.com/one\nhttp://b.example.com/two  # trailing\n",
        )
        self.assertEqual(
            openapi.load_targets_file(path),
            ["https://a.example.com/one", "http://b.example.com/two"],
        )

    def test_rejects_relative_urls_with_line_number(self):
        path = self.write_temp("targets.txt", "https://ok.example.com/\nexample.com/nope\n")
        with self.assertRaises(openapi.TargetError) as ctx:
            openapi.load_targets_file(path)
        self.assertIn("line 2", str(ctx.exception))

    def test_missing_file_is_a_target_error(self):
        with self.assertRaises(openapi.TargetError):
            openapi.load_targets_file("/nonexistent/targets.txt")


class OpenApiTests(TempFileMixin, unittest.TestCase):
    OPENAPI3 = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://api.example.com/v1"}],
        "paths": {
            "/users": {"get": {}, "post": {}},
            "/users/{userId}": {"get": {}},
            "/admin/purge": {"post": {}},
        },
    }

    SWAGGER2 = {
        "swagger": "2.0",
        "host": "api.example.com",
        "basePath": "/v2/",
        "schemes": ["https"],
        "paths": {"/ping": {"get": {}}},
    }

    def test_openapi3_paths_with_server_url(self):
        path = self.write_temp("openapi.json", json.dumps(self.OPENAPI3))
        self.assertEqual(
            openapi.load_openapi(path),
            ["https://api.example.com/v1/users", "https://api.example.com/v1/users/1"],
        )

    def test_method_filter(self):
        path = self.write_temp("openapi.json", json.dumps(self.OPENAPI3))
        urls = openapi.load_openapi(path, methods=("post",))
        self.assertIn("https://api.example.com/v1/admin/purge", urls)
        self.assertNotIn("https://api.example.com/v1/users/1", urls)

    def test_base_url_override(self):
        path = self.write_temp("openapi.json", json.dumps(self.OPENAPI3))
        urls = openapi.load_openapi(path, base_url="https://staging.example.com/api/")
        self.assertTrue(all(u.startswith("https://staging.example.com/api/") for u in urls))

    def test_swagger2_host_and_basepath(self):
        path = self.write_temp("swagger.json", json.dumps(self.SWAGGER2))
        self.assertEqual(openapi.load_openapi(path), ["https://api.example.com/v2/ping"])

    def test_yaml_is_rejected_explicitly(self):
        path = self.write_temp("openapi.yaml", "openapi: 3.0.0\npaths:\n  /a:\n    get: {}\n")
        with self.assertRaises(openapi.TargetError) as ctx:
            openapi.load_openapi(path)
        message = str(ctx.exception)
        self.assertIn("JSON only", message)
        self.assertIn("YAML is not supported", message)

    def test_document_without_server_needs_a_base(self):
        path = self.write_temp("openapi.json", json.dumps({"paths": {"/a": {"get": {}}}}))
        with self.assertRaises(openapi.TargetError) as ctx:
            openapi.load_openapi(path)
        self.assertIn("--openapi-base", str(ctx.exception))

    def test_invalid_json_is_reported(self):
        path = self.write_temp("openapi.json", "{not json")
        with self.assertRaises(openapi.TargetError):
            openapi.load_openapi(path)

    def test_document_without_paths_is_reported(self):
        path = self.write_temp("openapi.json", json.dumps({"openapi": "3.0.0"}))
        with self.assertRaises(openapi.TargetError):
            openapi.load_openapi(path)


class NormaliseTargetTests(unittest.TestCase):
    def test_requires_a_scheme(self):
        with self.assertRaises(openapi.TargetError):
            openapi.normalise_target("api.example.com/v1")

    def test_accepts_http_and_https(self):
        self.assertEqual(
            openapi.normalise_target(" https://api.example.com/v1 "),
            "https://api.example.com/v1",
        )


class ExtraHeaderTests(unittest.TestCase):
    def test_parses_name_and_value(self):
        self.assertEqual(
            sanitise_extra_headers(["X-Api-Key: abc123"]), [("X-Api-Key", "abc123")]
        )

    def test_refuses_credential_headers(self):
        for bad in ["Cookie: a=b", "authorization: Bearer x", "Origin: https://evil.tld"]:
            with self.assertRaises(ValueError):
                sanitise_extra_headers([bad])

    def test_rejects_malformed_header(self):
        with self.assertRaises(ValueError):
            sanitise_extra_headers(["not-a-header"])


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(argv, stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def test_no_targets_is_a_usage_error(self):
        code, _, err = self.run_cli(["--no-banner"])
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("no targets", err)

    def test_list_rules_emits_the_catalogue(self):
        code, out, _ = self.run_cli(["--list-rules"])
        self.assertEqual(code, cli.EXIT_CLEAN)
        catalogue = json.loads(out)
        self.assertIn("reflect-arbitrary", catalogue)
        self.assertIn("severities", catalogue["reflect-arbitrary"])
        for rule in catalogue.values():
            self.assertTrue(rule["reference"].startswith("https://www.cross-origin.com/"))

    def test_unreadable_targets_file_exits_two(self):
        code, _, err = self.run_cli(["--no-banner", "--targets-file", "/nope/targets.txt"])
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("cannot read", err)

    def test_bad_target_exits_two(self):
        code, _, err = self.run_cli(["--no-banner", "not-a-url"])
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("scheme", err)

    def test_parser_help_declares_defensive_use(self):
        parser = cli.build_parser()
        text = parser.format_help()
        self.assertIn("DEFENSIVE USE ONLY", text)
        self.assertIn("never sends credentials", text)
        self.assertIn("exit codes", text)
        self.assertIn("Reference:", text)

    def test_collect_targets_deduplicates(self):
        parser = cli.build_parser()
        args = parser.parse_args(["https://a.example.com/", "https://a.example.com/"])
        self.assertEqual(cli.collect_targets(args), ["https://a.example.com/"])

    def test_banner_text_states_the_authorisation_rule(self):
        self.assertIn("Only scan hosts you own", cli.BANNER_LONG)
        self.assertIn("never does", cli.BANNER_LONG)
        self.assertIn("authorised", cli.BANNER_SHORT)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

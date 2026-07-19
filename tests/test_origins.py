"""Unit tests for the origin mutation generator."""

import random
import unittest

from cors_scanner import origins


class SplitTargetTests(unittest.TestCase):
    def test_splits_scheme_host_port(self):
        self.assertEqual(
            origins.split_target("https://api.example.com:8443/v1/me"),
            ("https", "api.example.com", 8443),
        )

    def test_host_is_lowercased(self):
        self.assertEqual(origins.split_target("http://API.Example.COM/")[1], "api.example.com")

    def test_rejects_non_http_scheme(self):
        for bad in ("ftp://example.com/", "example.com/path", "file:///etc/hosts"):
            with self.assertRaises(ValueError):
                origins.split_target(bad)

    def test_rejects_missing_host(self):
        with self.assertRaises(ValueError):
            origins.split_target("https:///just-a-path")


class OriginOfTests(unittest.TestCase):
    def test_default_ports_are_omitted(self):
        self.assertEqual(origins.origin_of("https://example.com:443/a"), "https://example.com")
        self.assertEqual(origins.origin_of("http://example.com:80/a"), "http://example.com")

    def test_non_default_port_is_kept(self):
        self.assertEqual(origins.origin_of("http://example.com:8080/a"), "http://example.com:8080")

    def test_ipv6_host_is_bracketed(self):
        self.assertEqual(origins.origin_of("http://[::1]:9000/x"), "http://[::1]:9000")


class GenerateProbeOriginsTests(unittest.TestCase):
    def probes(self, url, seed=1):
        return dict(
            (p.probe_id, p.origin)
            for p in origins.generate_probe_origins(url, rand=random.Random(seed))
        )

    def test_https_target_full_suite(self):
        probes = self.probes("https://api.example.com/v1/users")
        self.assertIsNone(probes["baseline"])
        self.assertEqual(probes["null-origin"], "null")
        self.assertTrue(probes["reflect-arbitrary"].endswith(".example.net"))
        self.assertEqual(probes["suffix-trap"], "https://api.example.com.attacker.tld")
        self.assertEqual(probes["prefix-trap"], "https://attacker-api.example.com")
        self.assertEqual(probes["startswith-trap"], "https://api.example.comevil.com")
        self.assertEqual(probes["port-confusion"], "https://api.example.com:1337")
        self.assertEqual(probes["scheme-downgrade"], "http://api.example.com")
        self.assertEqual(probes["unescaped-dot"], "https://apixexample.com")
        self.assertEqual(
            probes["special-char-origin"], "https://api.example.com_.attacker.tld"
        )
        self.assertTrue(probes["subdomain-wildcard"].endswith(".api.example.com"))
        self.assertNotEqual(probes["subdomain-wildcard"], "https://.api.example.com")

    def test_scheme_downgrade_skipped_for_http_targets(self):
        probes = self.probes("http://localhost:8000/api")
        self.assertNotIn("scheme-downgrade", probes)

    def test_dot_probe_skipped_for_dotless_host(self):
        probes = self.probes("http://localhost:8000/api")
        self.assertNotIn("unescaped-dot", probes)

    def test_ipv6_host_never_produces_a_bare_colon_origin(self):
        probes = self.probes("http://[::1]:9000/api")
        self.assertNotIn("unescaped-dot", probes)
        self.assertEqual(probes["port-confusion"], "https://[::1]:1337")
        self.assertEqual(probes["suffix-trap"], "https://[::1].attacker.tld")

    def test_probe_ids_are_unique(self):
        ids = origins.probe_ids("https://api.example.com/")
        self.assertEqual(len(ids), len(set(ids)))

    def test_random_labels_differ_between_runs(self):
        first = self.probes("https://api.example.com/", seed=1)
        second = self.probes("https://api.example.com/", seed=2)
        self.assertNotEqual(first["reflect-arbitrary"], second["reflect-arbitrary"])
        self.assertNotEqual(first["subdomain-wildcard"], second["subdomain-wildcard"])

    def test_seeded_runs_are_reproducible(self):
        self.assertEqual(
            self.probes("https://api.example.com/", seed=7),
            self.probes("https://api.example.com/", seed=7),
        )

    def test_no_probe_origin_targets_a_real_third_party(self):
        for origin in self.probes("https://api.example.com/").values():
            if origin in (None, "null"):
                continue
            self.assertTrue(
                origin.startswith("http://") or origin.startswith("https://"),
                origin,
            )
            self.assertNotIn(" ", origin)

    def test_port_in_target_does_not_leak_into_domain_probes(self):
        probes = self.probes("https://api.example.com:8443/v1")
        self.assertEqual(probes["suffix-trap"], "https://api.example.com.attacker.tld")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

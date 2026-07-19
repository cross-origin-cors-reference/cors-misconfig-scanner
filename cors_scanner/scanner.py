"""Scan orchestration: run the probe suite over targets and collect findings."""

import random
from concurrent.futures import ThreadPoolExecutor

from . import engine, origins
from .http_client import Client


class TargetResult(object):
    """Everything the scanner learned about one target."""

    __slots__ = ("target", "findings", "probes", "error")

    def __init__(self, target, findings=None, probes=None, error=None):
        self.target = target
        self.findings = list(findings or [])
        self.probes = list(probes or [])  # list of (ProbeOrigin, Response)
        self.error = error

    def as_dict(self, include_probes=False):
        data = {
            "target": self.target,
            "error": self.error,
            "findings": [f.as_dict() for f in self.findings],
        }
        if include_probes:
            data["probes"] = [
                {
                    "probe_id": p.probe_id,
                    "origin_sent": p.origin,
                    "label": p.label,
                    "response": r.as_dict(),
                }
                for p, r in self.probes
            ]
        return data


class Scanner(object):
    def __init__(
        self,
        client=None,
        concurrency=4,
        method="GET",
        preflight=False,
        rand=None,
        **client_kwargs
    ):
        self.client = client or Client(**client_kwargs)
        self.concurrency = max(1, int(concurrency))
        self.method = method.upper()
        self.preflight = preflight
        self.rand = rand or random

    # -- single target ---------------------------------------------------
    def scan_target(self, target):
        try:
            origins.split_target(target)
        except ValueError as exc:
            return TargetResult(target, error=str(exc))

        probes = origins.generate_probe_origins(target, rand=self.rand)
        pairs = []
        for probe in probes:
            response = self.client.request(target, method=self.method, origin=probe.origin)
            pairs.append((probe, response))
            if self.preflight and probe.origin is not None:
                pre = self.client.request(
                    target,
                    method="OPTIONS",
                    origin=probe.origin,
                    request_headers={
                        "Access-Control-Request-Method": self.method,
                        "Access-Control-Request-Headers": "x-requested-with",
                    },
                )
                pairs.append((probe, pre))

        reachable = [r for _, r in pairs if r.ok]
        if not reachable:
            first_error = next((r.error for _, r in pairs if r.error), "unreachable")
            return TargetResult(target, probes=pairs, error=first_error)

        findings = engine.analyse(target, pairs)
        return TargetResult(target, findings=findings, probes=pairs)

    # -- many targets ----------------------------------------------------
    def scan(self, targets, on_result=None):
        """Scan targets, at most ``concurrency`` at a time.

        Probes for a single target run sequentially so one host is never hit by
        several requests at once; parallelism is across targets only.
        """
        results = []
        targets = list(targets)
        if not targets:
            return results
        workers = min(self.concurrency, len(targets))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for result in pool.map(self.scan_target, targets):
                results.append(result)
                if on_result is not None:
                    on_result(result)
        return results


def summarise(results, fail_on="high"):
    """Return ``(counts_by_severity, worst_severity_or_None, has_errors)``."""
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

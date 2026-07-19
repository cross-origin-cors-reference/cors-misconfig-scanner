"""Reference links used in finding explanations.

Each finding carries one "Reference" link to background reading that actually
explains the mechanism behind the finding. Links are built from a single base
so they are trivial to audit or strip.
"""

BASE = "https://www.cross-origin.com"

# Canonical paths (always with a trailing slash).
_PATHS = {
    "origin_matching": "/core-cors-mechanics-same-origin-policy-fundamentals/origin-matching-rules-validation/",
    "same_origin_eval": "/core-cors-mechanics-same-origin-policy-fundamentals/origin-matching-rules-validation/how-browsers-evaluate-same-origin-policy/",
    "localhost_origins": "/core-cors-mechanics-same-origin-policy-fundamentals/origin-matching-rules-validation/why-localhost-and-127-0-0-1-are-different-origins/",
    "credentials": "/core-cors-mechanics-same-origin-policy-fundamentals/credential-sharing-security-boundaries/",
    "acac": "/core-cors-mechanics-same-origin-policy-fundamentals/credential-sharing-security-boundaries/understanding-access-control-allow-credentials/",
    "vary_origin": "/server-side-cors-configuration-header-management/access-control-header-directives/handling-vary-origin-header-correctly/",
    "wildcard_risks": "/server-side-cors-configuration-header-management/wildcard-risks-mitigation/",
    "reflection_vs_wildcard": "/server-side-cors-configuration-header-management/cors-security-auditing/wildcard-vs-dynamic-origin-reflection-when-to-use-each/",
    "audit_checklist": "/server-side-cors-configuration-header-management/cors-security-auditing/cors-security-audit-checklist/",
    "dynamic_allowlist": "/server-side-cors-configuration-header-management/dynamic-origin-validation-patterns/expressjs-dynamic-origin-allowlist-implementation/",
    "nginx_multi_origin": "/server-side-cors-configuration-header-management/dynamic-origin-validation-patterns/configuring-cors-in-nginx-for-multiple-origins/",
    "subdomain_credentials": "/server-side-cors-configuration-header-management/credential-sync-across-subdomains/",
    "duplicate_acao": "/cross-origin-debugging-error-diagnosis/proxy-layer-cors-troubleshooting/fixing-duplicate-access-control-allow-origin-header/",
    "curl_preflight": "/cross-origin-debugging-error-diagnosis/curl-cors-reproduction/simulating-preflight-with-curl-options/",
    "preflight_options": "/core-cors-mechanics-same-origin-policy-fundamentals/simple-vs-preflight-requests/why-preflight-requests-use-options-method/",
}


def ref(key):
    """Return the absolute URL for a reference key."""
    try:
        return BASE + _PATHS[key]
    except KeyError:  # pragma: no cover - programmer error guard
        raise KeyError("unknown reference key: %r" % (key,))


def all_references():
    """Return {key: url} for every known reference."""
    return dict((k, BASE + v) for k, v in _PATHS.items())

"""Target loading: plain lists, target files and OpenAPI/Swagger JSON.

Only JSON is supported for OpenAPI documents. YAML is deliberately *not*
parsed: a correct YAML parser is far outside what a zero-dependency tool
should hand-roll, and a partial one silently mis-reads real documents. Convert
the document to JSON first (most OpenAPI tooling will do this for you) and
point the scanner at that.
"""

import json
import os
from urllib.parse import urljoin, urlsplit


class TargetError(Exception):
    """Raised for unusable target input."""


def load_targets_file(path):
    """One URL per line. Blank lines and ``#`` comments are ignored."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError as exc:
        raise TargetError("cannot read targets file %s: %s" % (path, exc.strerror or exc))

    targets = []
    for number, raw in enumerate(lines, 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if not line.startswith(("http://", "https://")):
            raise TargetError(
                "%s line %d: targets must be absolute http(s) URLs, got %r"
                % (path, number, line)
            )
        targets.append(line)
    return targets


def _looks_like_yaml(text):
    stripped = text.lstrip()
    return not stripped.startswith(("{", "["))


def load_openapi(path, base_url=None, methods=("get",)):
    """Extract absolute URLs from an OpenAPI 2/3 JSON document.

    ``base_url`` overrides the server/host recorded in the document, and is
    required when the document has no absolute server URL.
    """
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        raise TargetError("cannot read %s: %s" % (path, exc.strerror or exc))

    if _looks_like_yaml(text):
        raise TargetError(
            "%s does not look like JSON. This tool reads OpenAPI documents in "
            "JSON only - YAML is not supported and is not partially parsed. "
            "Convert the document to JSON and retry." % (os.path.basename(path),)
        )

    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise TargetError("%s is not valid JSON: %s" % (os.path.basename(path), exc))

    if not isinstance(doc, dict):
        raise TargetError("%s: expected a JSON object at the document root" % (path,))

    paths = doc.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise TargetError("%s: no 'paths' object found in the document" % (path,))

    base = base_url or _document_base(doc)
    if not base:
        raise TargetError(
            "%s: the document declares no absolute server URL; pass "
            "--openapi-base https://host/ to say where the API lives" % (path,)
        )
    if not base.endswith("/"):
        base += "/"

    wanted = set(m.lower() for m in methods)
    targets = []
    seen = set()
    for template, item in sorted(paths.items()):
        if not isinstance(item, dict):
            continue
        if wanted and not (wanted & set(k.lower() for k in item)):
            continue
        concrete = _fill_path_params(template)
        url = urljoin(base, concrete.lstrip("/"))
        if url not in seen:
            seen.add(url)
            targets.append(url)

    if not targets:
        raise TargetError(
            "%s: no paths matched methods %s" % (path, ", ".join(sorted(wanted)))
        )
    return targets


def _document_base(doc):
    """Absolute base URL from an OpenAPI 3 'servers' or Swagger 2 'host'."""
    servers = doc.get("servers")
    if isinstance(servers, list):
        for server in servers:
            if isinstance(server, dict):
                url = server.get("url")
                if isinstance(url, str) and url.startswith(("http://", "https://")):
                    return url
    host = doc.get("host")
    if isinstance(host, str) and host:
        schemes = doc.get("schemes")
        scheme = "https"
        if isinstance(schemes, list) and schemes:
            scheme = "https" if "https" in schemes else str(schemes[0])
        base_path = doc.get("basePath") or "/"
        return "%s://%s%s" % (scheme, host, base_path)
    return None


def _fill_path_params(template):
    """Replace ``{id}``-style parameters with a harmless placeholder.

    A path template cannot be requested as-is. The placeholder '1' is used
    because it is valid for the overwhelmingly common integer id case; CORS
    headers are usually emitted regardless of whether the resource exists, and
    the scanner treats 4xx responses as perfectly good evidence.
    """
    out = []
    depth = 0
    for char in template:
        if char == "{":
            depth += 1
            continue
        if char == "}":
            if depth:
                depth -= 1
                out.append("1")
            continue
        if depth == 0:
            out.append(char)
    return "".join(out)


def normalise_target(raw):
    """Validate a CLI-supplied target, adding no magic beyond a scheme check."""
    target = raw.strip()
    if not target:
        raise TargetError("empty target")
    if not target.startswith(("http://", "https://")):
        raise TargetError(
            "target %r must include a scheme, e.g. https://%s" % (raw, target)
        )
    if not urlsplit(target).hostname:
        raise TargetError("target %r has no host" % (raw,))
    return target

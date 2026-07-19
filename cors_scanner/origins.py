"""Origin mutation generator.

Given a target URL this module produces the list of ``Origin`` header values
the scanner will send. Every generated origin points at a domain the operator
does not control (``attacker.tld`` is a reserved-by-convention invalid TLD and
``example.net`` is IANA-reserved), so no probe can ever cause the target to
talk to a real third party. The probes are sent *to the target only*; the
origins are strings in a request header, nothing is ever fetched from them.
"""

import random
import string
from collections import namedtuple

from urllib.parse import urlsplit

#: A single origin probe.
#:
#: probe_id -- stable identifier, matches a rule id in :mod:`cors_scanner.engine`
#: origin   -- the exact string sent as the ``Origin`` request header,
#:             or ``None`` for the baseline probe which sends no Origin header
#: label    -- short human description of what the probe is testing
ProbeOrigin = namedtuple("ProbeOrigin", "probe_id origin label")

# Domains used to build hostile origins. Neither resolves to anything the
# scanner or the target will contact.
ATTACKER_DOMAIN = "attacker.tld"
UNRELATED_DOMAIN = "example.net"

_LABEL_ALPHABET = string.ascii_lowercase + string.digits


def random_label(rand=None, length=10):
    """Return a random DNS label used to make probes unguessable/uncacheable."""
    rnd = rand or random
    return "".join(rnd.choice(_LABEL_ALPHABET) for _ in range(length))


def split_target(url):
    """Return ``(scheme, host, port_or_None)`` for a target URL.

    Raises ``ValueError`` when the URL has no usable scheme or host.
    """
    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError("target must be an http:// or https:// URL: %r" % (url,))
    host = parts.hostname
    if not host:
        raise ValueError("target URL has no host: %r" % (url,))
    return scheme, host.lower(), parts.port


def origin_of(url):
    """Return the serialised origin of a URL (scheme://host[:port])."""
    scheme, host, port = split_target(url)
    default = 443 if scheme == "https" else 80
    hostpart = "[%s]" % host if ":" in host else host
    if port is None or port == default:
        return "%s://%s" % (scheme, hostpart)
    return "%s://%s:%d" % (scheme, hostpart, port)


def generate_probe_origins(url, rand=None):
    """Build the full probe list for ``url``.

    Probes that cannot apply to the target are omitted rather than emitted with
    a nonsense origin: the scheme-downgrade probe is skipped for plaintext
    targets, and the dot-confusion probe is skipped for hosts with no dot.
    """
    rnd = rand or random
    scheme, host, port = split_target(url)
    bracketed = "[%s]" % host if ":" in host else host

    probes = [
        ProbeOrigin(
            "baseline",
            None,
            "control request with no Origin header",
        ),
        ProbeOrigin(
            "reflect-arbitrary",
            "https://%s.%s" % (random_label(rnd), UNRELATED_DOMAIN),
            "a wholly unrelated random origin",
        ),
        ProbeOrigin(
            "null-origin",
            "null",
            "the opaque 'null' origin used by sandboxed iframes",
        ),
        ProbeOrigin(
            "suffix-trap",
            "https://%s.%s" % (bracketed, ATTACKER_DOMAIN),
            "target domain as a prefix of an attacker domain",
        ),
        ProbeOrigin(
            "prefix-trap",
            "https://attacker-%s" % (bracketed,),
            "attacker label glued in front of the target domain",
        ),
        ProbeOrigin(
            "startswith-trap",
            "https://%sevil.com" % (bracketed,),
            "target domain extended with attacker-controlled characters",
        ),
        ProbeOrigin(
            "subdomain-wildcard",
            "https://%s.%s" % (random_label(rnd), bracketed),
            "an arbitrary subdomain of the target domain",
        ),
        ProbeOrigin(
            "port-confusion",
            "https://%s:1337" % (bracketed,),
            "the target domain on an unexpected port",
        ),
        ProbeOrigin(
            "special-char-origin",
            "https://%s_.%s" % (bracketed, ATTACKER_DOMAIN),
            "target domain plus an underscore, mishandled by some parsers",
        ),
    ]

    if scheme == "https":
        probes.append(
            ProbeOrigin(
                "scheme-downgrade",
                "http://%s" % (bracketed,),
                "same host over plaintext http",
            )
        )

    # An unescaped '.' in an allowlist regex matches any character, so
    # api.example.com would also match apiXexample.com. Only meaningful for
    # hosts that actually contain a dot (skipped for IPv6 literals).
    if "." in host and ":" not in host:
        head, _, tail = host.partition(".")
        probes.append(
            ProbeOrigin(
                "unescaped-dot",
                "https://%sx%s" % (head, tail),
                "dot replaced by a literal character (unescaped regex dot)",
            )
        )

    return probes


def probe_ids(url, rand=None):
    """Convenience: the ordered probe ids that apply to ``url``."""
    return [p.probe_id for p in generate_probe_origins(url, rand=rand)]

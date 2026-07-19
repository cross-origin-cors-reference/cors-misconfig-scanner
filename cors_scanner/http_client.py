"""Minimal, deliberately boring HTTP client built on ``urllib``.

Design constraints that matter for a security scanner:

* **No credentials, ever.** No cookie jar is installed, no ``Authorization``
  header is set, and ``--header`` values are filtered so a user cannot
  accidentally turn the scanner into an authenticated client.
* **No redirect following.** A 30x response is data: following it would move
  the probe to a different origin and produce misleading findings.
* **Response bodies are discarded.** Only status and headers are retained;
  at most a few bytes are read to drain the socket.
"""

import socket
import ssl
import time
import urllib.error
import urllib.request

#: Header names that would make the scanner act as an authenticated client.
FORBIDDEN_HEADERS = frozenset(
    ["cookie", "authorization", "proxy-authorization", "origin"]
)

DEFAULT_USER_AGENT = "cors-misconfig-scanner/1.0 (+defensive CORS audit; header-inspection only)"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Turn redirects into ordinary responses instead of following them."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Response(object):
    """A probe response: status, headers and (optionally) a transport error."""

    __slots__ = ("url", "status", "headers", "error", "elapsed")

    def __init__(self, url, status=None, headers=None, error=None, elapsed=0.0):
        self.url = url
        self.status = status
        self.headers = list(headers or [])  # list of (name, value), order kept
        self.error = error
        self.elapsed = elapsed

    @property
    def ok(self):
        return self.error is None

    def get_all(self, name):
        """All values for a header name, case-insensitively, in order."""
        low = name.lower()
        return [v for k, v in self.headers if k.lower() == low]

    def get(self, name, default=None):
        values = self.get_all(name)
        return values[0] if values else default

    def as_dict(self):
        return {
            "url": self.url,
            "status": self.status,
            "headers": [list(h) for h in self.headers],
            "error": self.error,
            "elapsed_ms": round(self.elapsed * 1000, 1),
        }


def sanitise_extra_headers(pairs):
    """Validate ``--header NAME: VALUE`` inputs.

    Returns a list of (name, value). Raises ``ValueError`` for malformed input
    or for headers that would attach credentials.
    """
    clean = []
    for raw in pairs or []:
        if ":" not in raw:
            raise ValueError("header must be in 'Name: value' form: %r" % (raw,))
        name, _, value = raw.partition(":")
        name = name.strip()
        value = value.strip()
        if not name:
            raise ValueError("header has an empty name: %r" % (raw,))
        if name.lower() in FORBIDDEN_HEADERS:
            raise ValueError(
                "refusing to send the %s header: this scanner never sends "
                "credentials, and Origin is controlled by the probe suite" % (name,)
            )
        clean.append((name, value))
    return clean


def build_opener(insecure=False):
    """Build a urllib opener with redirects disabled and no cookie handling."""
    handlers = [NoRedirect()]
    if insecure:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers)


class Client(object):
    """Performs single probe requests with retries and a per-request delay."""

    def __init__(
        self,
        timeout=10.0,
        retries=1,
        delay=0.0,
        user_agent=DEFAULT_USER_AGENT,
        extra_headers=None,
        insecure=False,
    ):
        self.timeout = timeout
        self.retries = max(0, int(retries))
        self.delay = max(0.0, float(delay))
        self.user_agent = user_agent
        self.extra_headers = list(extra_headers or [])
        self.opener = build_opener(insecure=insecure)

    def request(self, url, method="GET", origin=None, request_headers=None):
        """Send one probe. Never raises for HTTP or network failures."""
        headers = {"User-Agent": self.user_agent, "Accept": "*/*"}
        for name, value in self.extra_headers:
            headers[name] = value
        for name, value in (request_headers or {}).items():
            headers[name] = value
        if origin is not None:
            headers["Origin"] = origin

        last_error = None
        for attempt in range(self.retries + 1):
            if self.delay and attempt == 0:
                time.sleep(self.delay)
            elif attempt:
                time.sleep(min(2.0, self.delay + 0.25 * attempt))
            started = time.time()
            req = urllib.request.Request(url, method=method, headers=headers)
            try:
                resp = self.opener.open(req, timeout=self.timeout)
                try:
                    resp.read(1024)
                except Exception:  # body is irrelevant; never fail on it
                    pass
                finally:
                    resp.close()
                return Response(
                    url,
                    status=resp.status,
                    headers=list(resp.headers.items()),
                    elapsed=time.time() - started,
                )
            except urllib.error.HTTPError as exc:
                # 4xx/5xx and (because redirects are disabled) 30x all land
                # here. They are perfectly good CORS evidence.
                try:
                    exc.read(1024)
                except Exception:
                    pass
                finally:
                    exc.close()
                return Response(
                    url,
                    status=exc.code,
                    headers=list(exc.headers.items()) if exc.headers else [],
                    elapsed=time.time() - started,
                )
            except urllib.error.URLError as exc:
                last_error = _describe(exc.reason)
            except socket.timeout:
                last_error = "timed out after %.1fs" % self.timeout
            except (ValueError, OSError) as exc:
                last_error = _describe(exc)

        return Response(url, error=last_error or "request failed")


def _describe(reason):
    if isinstance(reason, socket.timeout):
        return "connection timed out"
    if isinstance(reason, ssl.SSLError):
        return "TLS error: %s" % (getattr(reason, "reason", None) or reason,)
    if isinstance(reason, OSError) and reason.strerror:
        return reason.strerror
    return str(reason) or reason.__class__.__name__

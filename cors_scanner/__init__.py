"""cors-misconfig-scanner: a defensive CORS misconfiguration scanner.

Standard library only. Python 3.9+.

The scanner sends ordinary GET/OPTIONS requests carrying a mutated ``Origin``
header and inspects the response headers. It never sends credentials, never
follows redirects, and never attempts to exploit anything it finds.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]

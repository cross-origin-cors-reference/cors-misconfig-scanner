"""Command line interface for cors-misconfig-scanner."""

import argparse
import json
import os
import random
import sys

from . import __version__, engine, openapi, report
from .http_client import Client, sanitise_extra_headers
from .references import ref
from .scanner import Scanner

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

BANNER_LONG = """\
cors-misconfig-scanner {version}

  This is a DEFENSIVE tool. Only scan hosts you own or are explicitly
  authorised in writing to test. Scanning third-party infrastructure without
  permission is unlawful in many jurisdictions.

  What it does:    sends ordinary requests with a mutated Origin header and
                   reads the response headers.
  What it never does: send cookies or Authorization headers, follow redirects,
                   write data, brute force, or exploit anything it finds.

  This notice is shown in full once. Set CORS_SCAN_NO_BANNER=1 or pass
  --no-banner to silence it entirely.
""".format(version=__version__)

BANNER_SHORT = (
    "cors-misconfig-scanner {version}: read-only Origin-header probing. "
    "Scan only hosts you are authorised to test.".format(version=__version__)
)

EPILOG = """\
exit codes:
  0  no findings at or above --fail-on
  1  at least one finding at or above --fail-on
  2  usage error, unreadable input, or every target unreachable

examples:
  python3 cors-scan https://api.example.com/v1/me
  python3 cors-scan --targets-file endpoints.txt --fail-on medium
  python3 cors-scan --openapi openapi.json --openapi-base https://api.example.com/ --json
  python3 cors-scan https://api.example.com/ --sarif > cors.sarif

severity depends on credentials: a reflected origin is graded critical when the
response also carries Access-Control-Allow-Credentials: true, and medium when it
does not, because without credentials an attacker only reads unauthenticated
responses. Run --list-rules to print the full rubric.

authorisation: this tool is for auditing infrastructure you control. It observes
response headers only and never attempts exploitation.

Reference: CORS security audit checklist - {ref}
""".format(ref=ref("audit_checklist"))


def _state_file():
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(
        os.path.expanduser("~"), ".local", "state"
    )
    return os.path.join(base, "cors-misconfig-scanner", "banner-seen")


def show_banner(stream):
    """Print the long authorisation notice once, the short one afterwards."""
    if os.environ.get("CORS_SCAN_NO_BANNER"):
        return
    marker = _state_file()
    first_run = True
    try:
        first_run = not os.path.exists(marker)
    except OSError:
        pass
    if first_run:
        stream.write(BANNER_LONG + "\n")
        try:
            os.makedirs(os.path.dirname(marker), exist_ok=True)
            with open(marker, "w", encoding="utf-8") as handle:
                handle.write(__version__)
        except OSError:
            # A read-only or sandboxed home is fine; we just show the long
            # banner again next time.
            pass
    else:
        stream.write(BANNER_SHORT + "\n")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="cors-scan",
        description=(
            "Probe HTTP endpoints for dangerous Cross-Origin Resource Sharing "
            "configurations and report exploitability with remediation. "
            "DEFENSIVE USE ONLY: the scanner observes response headers, never "
            "sends credentials, and never attempts exploitation. Scan only "
            "hosts you are authorised to test."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("targets", nargs="*", help="one or more absolute http(s) URLs")

    source = parser.add_argument_group("target sources")
    source.add_argument(
        "--targets-file",
        metavar="PATH",
        help="file with one URL per line; blank lines and '#' comments ignored",
    )
    source.add_argument(
        "--openapi",
        metavar="PATH",
        help="OpenAPI/Swagger document in JSON (YAML is not supported)",
    )
    source.add_argument(
        "--openapi-base",
        metavar="URL",
        help="base URL for --openapi paths; required if the document has none",
    )
    source.add_argument(
        "--openapi-methods",
        metavar="M[,M...]",
        default="get",
        help="only include paths declaring these methods (default: get)",
    )

    probing = parser.add_argument_group("probing")
    probing.add_argument(
        "--method",
        default="GET",
        help="HTTP method used for the probe requests (default: GET)",
    )
    probing.add_argument(
        "--preflight",
        action="store_true",
        help="additionally send an OPTIONS preflight for every probe origin",
    )
    probing.add_argument(
        "--header",
        action="append",
        metavar="'Name: value'",
        help="extra request header, repeatable; credential headers are refused",
    )
    probing.add_argument(
        "--insecure",
        action="store_true",
        help="do not verify TLS certificates (for staging hosts with self-signed certs)",
    )
    probing.add_argument(
        "--seed",
        type=int,
        metavar="N",
        help="seed the random labels used in probe origins, for reproducible runs",
    )

    rate = parser.add_argument_group("rate control (polite by default)")
    rate.add_argument(
        "--concurrency",
        type=int,
        default=4,
        metavar="N",
        help="targets probed in parallel; probes within a target are always "
        "sequential (default: 4)",
    )
    rate.add_argument(
        "--delay",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help="pause before each request (default: 0)",
    )
    rate.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        metavar="SECONDS",
        help="per-request timeout (default: 10)",
    )
    rate.add_argument(
        "--retries",
        type=int,
        default=1,
        metavar="N",
        help="retries per request after a transport failure (default: 1)",
    )

    output = parser.add_argument_group("output")
    fmt = output.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="machine-readable JSON report")
    fmt.add_argument(
        "--sarif", action="store_true", help="SARIF 2.1.0 for GitHub code scanning"
    )
    fmt.add_argument(
        "--markdown", action="store_true", help="Markdown, suitable for a PR comment"
    )
    output.add_argument(
        "--output", "-o", metavar="PATH", help="write the report to a file instead of stdout"
    )
    output.add_argument(
        "--also-json",
        metavar="PATH",
        help="additionally write a JSON report of the same scan to PATH",
    )
    output.add_argument(
        "--also-markdown",
        metavar="PATH",
        help="additionally write a Markdown report of the same scan to PATH",
    )
    output.add_argument(
        "--include-probes",
        action="store_true",
        help="include every raw probe response in the JSON report",
    )
    output.add_argument(
        "--min-severity",
        choices=engine.SEVERITIES,
        default="info",
        help="hide findings below this severity in the text report (default: info)",
    )
    output.add_argument(
        "--color",
        choices=("auto", "always", "never"),
        default="auto",
        help="colourise the text report (default: auto)",
    )
    output.add_argument(
        "--no-banner", action="store_true", help="suppress the authorisation notice"
    )
    output.add_argument(
        "--quiet", "-q", action="store_true", help="only write the report, no progress"
    )

    behaviour = parser.add_argument_group("behaviour")
    behaviour.add_argument(
        "--fail-on",
        choices=engine.SEVERITIES,
        default="high",
        help="exit 1 when a finding at or above this severity exists (default: high)",
    )
    behaviour.add_argument(
        "--list-rules",
        action="store_true",
        help="print the rule catalogue and severity rubric as JSON, then exit",
    )
    behaviour.add_argument(
        "--version", action="version", version="cors-misconfig-scanner " + __version__
    )
    return parser


def collect_targets(args):
    """Assemble the target list from every source. Raises openapi.TargetError."""
    targets = []
    for raw in args.targets:
        targets.append(openapi.normalise_target(raw))
    if args.targets_file:
        targets.extend(openapi.load_targets_file(args.targets_file))
    if args.openapi:
        methods = [m.strip() for m in args.openapi_methods.split(",") if m.strip()]
        targets.extend(
            openapi.load_openapi(args.openapi, base_url=args.openapi_base, methods=methods)
        )

    deduped = []
    seen = set()
    for target in targets:
        if target not in seen:
            seen.add(target)
            deduped.append(target)
    return deduped


def main(argv=None, stdout=None, stderr=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr

    if args.list_rules:
        stdout.write(json.dumps(engine.rule_catalogue(), indent=2, sort_keys=True) + "\n")
        return EXIT_CLEAN

    try:
        extra_headers = sanitise_extra_headers(args.header)
    except ValueError as exc:
        parser.error(str(exc))

    try:
        targets = collect_targets(args)
    except openapi.TargetError as exc:
        stderr.write("error: %s\n" % exc)
        return EXIT_ERROR

    if not targets:
        parser.print_usage(stderr)
        stderr.write(
            "error: no targets. Pass one or more URLs, --targets-file or --openapi.\n"
        )
        return EXIT_ERROR

    if args.concurrency < 1:
        parser.error("--concurrency must be at least 1")
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    if args.retries < 0:
        parser.error("--retries cannot be negative")
    if args.delay < 0:
        parser.error("--delay cannot be negative")

    if not args.no_banner:
        show_banner(stderr)

    client = Client(
        timeout=args.timeout,
        retries=args.retries,
        delay=args.delay,
        extra_headers=extra_headers,
        insecure=args.insecure,
    )
    scanner = Scanner(
        client=client,
        concurrency=args.concurrency,
        method=args.method,
        preflight=args.preflight,
        rand=random.Random(args.seed) if args.seed is not None else random,
    )

    progress = None
    if not args.quiet and not args.json and not args.sarif and not args.markdown:
        total = len(targets)
        state = {"done": 0}

        def progress(result):
            state["done"] += 1
            stderr.write("  probed %d/%d %s\n" % (state["done"], total, result.target))

    try:
        results = scanner.scan(targets, on_result=progress)
    except KeyboardInterrupt:
        stderr.write("\ninterrupted\n")
        return EXIT_ERROR

    if all(r.error for r in results):
        stderr.write(
            "error: no target could be probed (first error: %s)\n" % results[0].error
        )
        return EXIT_ERROR

    if args.json:
        text = report.render_json(
            results, fail_on=args.fail_on, include_probes=args.include_probes
        )
    elif args.sarif:
        text = report.render_sarif(results, fail_on=args.fail_on)
    elif args.markdown:
        text = report.render_markdown(results, fail_on=args.fail_on)
    else:
        force = {"always": True, "never": False, "auto": None}[args.color]
        if args.output and force is None:
            force = False  # never write escape codes into a file
        text = report.render_text(
            results,
            fail_on=args.fail_on,
            colour=report.colour_enabled(stdout, force),
            min_severity=args.min_severity,
        )

    def write_file(path, content):
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(content + "\n")
            return True
        except OSError as exc:
            stderr.write("error: cannot write %s: %s\n" % (path, exc.strerror or exc))
            return False

    if args.output:
        if not write_file(args.output, text):
            return EXIT_ERROR
    else:
        stdout.write(text + "\n")

    # Side reports are rendered from the same scan; no extra requests are made.
    if args.also_json and not write_file(
        args.also_json,
        report.render_json(results, fail_on=args.fail_on, include_probes=args.include_probes),
    ):
        return EXIT_ERROR
    if args.also_markdown and not write_file(
        args.also_markdown, report.render_markdown(results, fail_on=args.fail_on)
    ):
        return EXIT_ERROR

    worst = None
    for result in results:
        for finding in result.findings:
            if worst is None or engine.severity_rank(finding.severity) > engine.severity_rank(worst):
                worst = finding.severity
    if worst is not None and engine.at_or_above(worst, args.fail_on):
        return EXIT_FINDINGS
    return EXIT_CLEAN

# cors-misconfig-scanner

A dependency-free CORS misconfiguration scanner for endpoints **you own**. It
sends ordinary HTTP requests with a mutated `Origin` header, reads the response
headers, and tells you which origin-validation bugs your server has, how bad
each one is, and exactly what to change.

> **Authorisation warning.** Only scan hosts you own or have written permission
> to test. Probing third-party infrastructure without authorisation is unlawful
> in many jurisdictions. This is a defensive tool for auditing your own
> deployment.
>
> **What it does:** sends `GET` (or `OPTIONS`) requests with a crafted `Origin`
> header and inspects the response headers.
> **What it never does:** send cookies or `Authorization` headers, follow
> redirects, modify data, brute force anything, or exploit any finding. It only
> observes headers. There is no exploit code in this repository.

Python 3.9+, standard library only, no build step, nothing to install.

---

## Contents

- [Why it exists](#why-it-exists)
- [How it works](#how-it-works)
- [The misconfiguration classes](#the-misconfiguration-classes)
- [Severity rubric](#severity-rubric)
- [Requirements](#requirements)
- [Running it](#running-it)
- [Full flag reference](#full-flag-reference)
- [Worked examples](#worked-examples)
- [Exit codes](#exit-codes)
- [Output formats](#output-formats)
- [CI integration and the GitHub Action](#ci-integration-and-the-github-action)
- [Limitations and what it deliberately does not do](#limitations-and-what-it-deliberately-does-not-do)
- [False positives and how to triage them](#false-positives-and-how-to-triage-them)
- [Python API](#python-api)
- [Repository layout](#repository-layout)
- [Further reading](#further-reading)
- [Contributing](#contributing)
- [Licence](#licence)

---

## Why it exists

CORS looks like a two-line configuration change and is in fact an
authorisation decision. The header `Access-Control-Allow-Origin` names who is
allowed to read your responses from inside someone else's browser tab, and
`Access-Control-Allow-Credentials: true` says they may do it while logged in as
the victim. Get the origin check wrong and any website on the internet can read
your authenticated API responses.

The mistakes are boringly consistent and they all come from validating the
`Origin` header as a *string* rather than as a *structured origin*:

```js
// every one of these is wrong
if (origin.endsWith('example.com')) allow(origin);
if (origin.startsWith('https://example.com')) allow(origin);
if (origin.includes('example.com')) allow(origin);
if (/https:\/\/.*example.com/.test(origin)) allow(origin);
res.setHeader('Access-Control-Allow-Origin', req.headers.origin); // just echo it
```

The reason these survive code review is that they *work*. The legitimate origin
is allowed, the application functions, tests pass. Nothing tells you that
`https://attacker-example.com` and `https://example.com.attacker.tld` are also
allowed until someone checks. This scanner is that check, automated, with the
severity graded by how exploitable the specific combination actually is.

## How it works

For each target URL:

1. It parses the URL into scheme, host and port, and derives the probe set from
   the host. Probes that cannot apply are skipped rather than sent as nonsense
   (a plaintext target gets no scheme-downgrade probe; a host with no dot gets
   no unescaped-dot probe).
2. It sends one request per probe, **sequentially per target**, each carrying a
   different `Origin` header. One extra baseline request is sent with no
   `Origin` header at all, so static headers can be told apart from ones
   computed from the request.
3. It records the status line and every `Access-Control-*` and `Vary` header of
   each response. Bodies are read only far enough to drain the socket and are
   then discarded.
4. The analysis engine — a pure function over those responses, with no I/O — 
   decides which probes were *reflected* (the exact origin sent came back in
   `Access-Control-Allow-Origin`), whether credentials are allowed, whether the
   response varies on `Origin`, and grades each finding accordingly.
5. Findings are rendered as text, JSON, SARIF or Markdown.

A probe counts as reflected when the ACAO value equals the origin that was
sent, compared case-insensitively and ignoring a trailing slash — servers
routinely lowercase or add a slash to the value they echo, and both are still
reflection. `Access-Control-Allow-Origin: *` is explicitly *not* treated as
reflection; it is graded by its own rule.

Requests are deliberately dull: no redirects are followed (a 30x would move the
probe to a different origin and produce a finding about the wrong server), no
cookie jar is installed, and `--header` refuses `Cookie`, `Authorization`,
`Proxy-Authorization` and `Origin` so the scanner cannot be turned into an
authenticated client by accident.

Concurrency is **across targets only**. A single host is never hit by two probes
at once, however high `--concurrency` is set.

### Anatomy of one probe

```http
GET /v1/me HTTP/1.1
Host: api.example.com
Origin: https://api.example.com.attacker.tld
User-Agent: cors-misconfig-scanner/1.0 (+defensive CORS audit; header-inspection only)
```

```http
HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://api.example.com.attacker.tld
Access-Control-Allow-Credentials: true
```

The server echoed an origin nobody at `example.com` controls, and said
credentials are welcome. That is a critical finding, and the two headers above
are the whole evidence: no exploitation is needed, or attempted, to know it.

## The misconfiguration classes

Each probe below is one `Origin` header value. `TARGET` stands for the target's
host, `RANDOM` for a fresh random label.

| Rule id | Origin sent | What a hit means |
| --- | --- | --- |
| `reflect-arbitrary` | `https://RANDOM.example.net` | The server echoes any origin. The allowlist either does not exist or is bypassed entirely. |
| `null-origin` | `null` | The literal string `null` is trusted. |
| `suffix-trap` | `https://TARGET.attacker.tld` | Signature of `origin.startsWith(target)` — the attacker registers a domain *beginning* with your name. |
| `prefix-trap` | `https://attacker-TARGET` | Signature of `origin.endsWith(target)` or `target in origin`. |
| `startswith-trap` | `https://TARGETevil.com` | Signature of an unanchored prefix comparison. |
| `unescaped-dot` | `https://apixexample.com` (for `api.example.com`) | Signature of a regex with an unescaped `.`. |
| `special-char-origin` | `https://TARGET_.attacker.tld` | The validator normalises or strips characters the browser does not. |
| `subdomain-wildcard` | `https://RANDOM.TARGET` | Every subdomain is trusted — effectively `*.your-domain`. |
| `scheme-downgrade` | `http://TARGET` (https targets only) | Plaintext origins are trusted by a TLS endpoint. |
| `port-confusion` | `https://TARGET:1337` | The port is not part of the comparison. |
| `wildcard-acao` / `wildcard-with-credentials` | derived from any response | `Access-Control-Allow-Origin: *`, alone or alongside credentials. |
| `vary-origin-missing` | derived | ACAO is computed from `Origin` but `Vary: Origin` is absent. |
| `acao-duplicate` | derived | Two layers both wrote `Access-Control-Allow-Origin`. |
| `credentials-enabled` | derived | Context: this endpoint allows credentialed cross-origin reads. |

### How each class is actually exploited (conceptually)

**Arbitrary reflection with credentials.** The attacker publishes a page. A
logged-in victim visits it. The page performs a credentialed cross-origin
request to your API; your server echoes the attacker's origin and says
credentials are allowed; the browser therefore hands the response body to the
attacker's JavaScript. Everything the victim can read through that endpoint —
profile data, tokens embedded in JSON, internal identifiers — is now readable
by the attacker's page. No XSS on your domain is required. The victim only had
to visit a page.

**Reflection without credentials.** The same flow, but the request carries no
cookies, so the attacker reads whatever an anonymous client would see. That is
often uninteresting for a public API and quite interesting for an internal one
whose access control is network position — an intranet service that trusts "you
reached me, so you are inside" can be read through an employee's browser.

**`null` origin.** `null` is what a browser sends from a sandboxed iframe, a
`file://` document, and some cross-origin redirect chains. An attacker's page
embeds `<iframe sandbox="allow-scripts" srcdoc="...">`; script inside it has
origin `null`, and if your allowlist contains `null`, that iframe is trusted.
Nobody owns `null`, which is precisely why it must never be on an allowlist.

**Suffix / prefix / substring traps.** If your check is
`origin.endsWith('example.com')`, the attacker registers `notexample.com` and
serves the exploit page from there. If it is
`origin.startsWith('https://example.com')`, they register
`example.com.attacker.tld`. Either way, the browser sends a perfectly valid
`Origin` that your allowlist happily accepts. Registration cost: the price of a
domain.

**Unescaped dot.** `/^https:\/\/api.example\.com$/` matches
`https://apiXexample.com` because the first `.` is a wildcard. That domain is
registerable.

**Subdomain wildcard.** Trusting `*.example.com` means the security of your API
is the security of your *weakest* subdomain. A dangling CNAME pointing at a
decommissioned SaaS account, a forgotten marketing microsite with a stored XSS,
a staging host with default credentials — any one of them becomes a foothold
that can read your authenticated API, because from the browser's point of view
the request comes from an allowed origin.

**Scheme downgrade.** `http://example.com` is a different origin from
`https://example.com`, and it is an origin any network attacker can impersonate
by answering a plaintext request. Trusting it discards the guarantee TLS was
bought for.

**Port confusion.** `https://example.com:1337` is a different origin too. If
your allowlist compares only the hostname, any service an attacker can get
listening on a port of your host — or any developer's tunnel — inherits API
access.

**Wildcard with credentials.** Browsers reject `Access-Control-Allow-Origin: *`
outright when the request is credentialed, so this specific pairing is *not* a
live browser exploit, and this scanner grades it `high` rather than `critical`
for exactly that reason. What it is: proof that your CORS layer emits header
combinations nobody validated, and a real risk to non-browser consumers —
gateways, SDKs and proxies that read the headers without enforcing the browser
rule.

**Missing `Vary: Origin`.** Not an origin-validation bug but a cache bug with
security consequences. If ACAO is computed from the request and the response
does not declare that it varies on `Origin`, a shared cache — your CDN, a
reverse proxy, a corporate proxy — can store the response produced for origin A
and serve it, ACAO header and all, to a request from origin B. It flips between
"leaks cross-origin access" and "breaks legitimate clients at random" depending
on who filled the cache.

## Severity rubric

Severity is a function of the misconfiguration **and** whether credentials are
allowed, because that is what decides whether an attacker reads authenticated
data or anonymous data.

| Rule | With `Access-Control-Allow-Credentials: true` | Without |
| --- | --- | --- |
| `reflect-arbitrary` | critical | medium |
| `null-origin` | critical | medium |
| `suffix-trap` | critical | medium |
| `prefix-trap` | critical | medium |
| `startswith-trap` | critical | medium |
| `unescaped-dot` | critical | medium |
| `special-char-origin` | critical | medium |
| `subdomain-wildcard` | high | low |
| `scheme-downgrade` | high | low |
| `port-confusion` | medium | info |
| `wildcard-with-credentials` | high (fixed) | n/a |
| `wildcard-acao` | n/a | info (fixed) |
| `vary-origin-missing` | medium | low |
| `acao-duplicate` | low (fixed) | low (fixed) |
| `credentials-enabled` | info (fixed) | n/a |

The reasoning:

- **critical** — an attacker-registerable origin can read authenticated
  responses from a victim's browser. Direct, remote, no user interaction beyond
  visiting a page.
- **high** — either the same read is possible but the attacker first needs
  something they do not automatically have (control of a subdomain, a position
  on the network), or the configuration is broken in a way browsers refuse to
  honour but other clients might.
- **medium** — an attacker can read *unauthenticated* responses cross-origin,
  or a cache can be made to serve credentialed CORS headers to the wrong
  origin.
- **low** — a weakness that needs a further prerequisite before it matters, or
  a correctness defect (duplicate headers) that breaks clients rather than
  exposing data.
- **info** — context you should know about, not a defect on its own.

`--fail-on` defaults to `high`, so a clean-but-permissive public API does not
break your pipeline while a credentialed reflection bug does. Print the machine-
readable rubric with `python3 cors-scan --list-rules`.

## Requirements

- Python 3.9 or newer. Nothing else.
- Network access to the targets you are scanning.

No packages, no virtualenv, no build. Verify with:

```sh
python3 --version
```

## Running it

Clone and run in place:

```sh
git clone https://github.com/cross-origin-com/cors-misconfig-scanner.git
cd cors-misconfig-scanner
python3 cors-scan https://api.example.com/v1/status
```

Optionally make it directly executable and put it on your `PATH`:

```sh
chmod +x cors-scan
ln -s "$PWD/cors-scan" ~/.local/bin/cors-scan
cors-scan https://api.example.com/v1/status
```

The first run prints the full authorisation notice to stderr; later runs print a
one-line reminder. Suppress it with `--no-banner` or `CORS_SCAN_NO_BANNER=1`.

Multiple targets, from the command line or a file:

```sh
python3 cors-scan https://api.example.com/v1/me https://api.example.com/v1/orders

cat > endpoints.txt <<'EOF'
# public
https://api.example.com/v1/status
# authenticated
https://api.example.com/v1/me
EOF
python3 cors-scan --targets-file endpoints.txt
```

From an OpenAPI document (JSON only — see
[limitations](#limitations-and-what-it-deliberately-does-not-do)):

```sh
python3 cors-scan --openapi openapi.json --openapi-base https://api.example.com/
```

## Full flag reference

### Target sources

| Flag | Default | Meaning |
| --- | --- | --- |
| `targets...` | — | One or more absolute `http(s)` URLs as positional arguments. |
| `--targets-file PATH` | — | File with one URL per line. Blank lines and everything after `#` are ignored. |
| `--openapi PATH` | — | Extract paths from an OpenAPI 3 or Swagger 2 document **in JSON**. Path parameters such as `{id}` are filled with `1`. |
| `--openapi-base URL` | document's `servers[0].url` or `host`+`basePath` | Base URL for the extracted paths. Required when the document declares no absolute server. |
| `--openapi-methods M[,M...]` | `get` | Only include paths that declare at least one of these methods. |

Targets from all sources are combined and de-duplicated.

### Probing

| Flag | Default | Meaning |
| --- | --- | --- |
| `--method METHOD` | `GET` | HTTP method for probe requests. |
| `--preflight` | off | Additionally send an `OPTIONS` preflight (with `Access-Control-Request-Method`) for every probe origin. Doubles the request count. |
| `--header 'Name: value'` | — | Extra request header; repeatable. `Cookie`, `Authorization`, `Proxy-Authorization` and `Origin` are refused. |
| `--insecure` | off | Do not verify TLS certificates. For staging hosts with self-signed certificates. |
| `--seed N` | random | Seed the random labels in probe origins, for reproducible runs. |

### Rate control

| Flag | Default | Meaning |
| --- | --- | --- |
| `--concurrency N` | `4` | Targets probed in parallel. Probes within one target are always sequential. |
| `--delay SECONDS` | `0` | Pause before each request. Use `0.2`–`1` against production. |
| `--timeout SECONDS` | `10` | Per-request timeout. |
| `--retries N` | `1` | Retries after a transport failure (not after an HTTP error status — those are evidence, not failures). |

A default scan is 10–11 requests per target: one baseline plus one per
applicable probe. With `--preflight` it is roughly double.

### Output

| Flag | Default | Meaning |
| --- | --- | --- |
| `--json` | — | JSON report on stdout. |
| `--sarif` | — | SARIF 2.1.0 report, ingestible by GitHub code scanning. |
| `--markdown` | — | Markdown report, suitable for a PR comment. |
| `--output PATH`, `-o` | stdout | Write the report to a file. |
| `--also-json PATH` | — | Additionally write a JSON report of the same scan. No extra requests. |
| `--also-markdown PATH` | — | Additionally write a Markdown report of the same scan. No extra requests. |
| `--include-probes` | off | Include every raw probe response in the JSON report. |
| `--min-severity S` | `info` | Hide findings below this severity in the **text** report. The summary line still counts everything. |
| `--color auto\|always\|never` | `auto` | Colourise the text report. `NO_COLOR` in the environment disables colour. |
| `--no-banner` | off | Suppress the authorisation notice. |
| `--quiet`, `-q` | off | Do not print per-target progress to stderr. |

`--json`, `--sarif` and `--markdown` are mutually exclusive.

### Behaviour

| Flag | Default | Meaning |
| --- | --- | --- |
| `--fail-on S` | `high` | Exit 1 when any finding is at or above severity `S`. |
| `--list-rules` | — | Print the rule catalogue and severity rubric as JSON, then exit 0. |
| `--version` | — | Print the version and exit. |
| `--help`, `-h` | — | Full usage, including the exit-code table. |

## Worked examples

### A badly configured endpoint

```console
$ python3 cors-scan http://127.0.0.1:8731/reflect-any --color never --quiet

== http://127.0.0.1:8731/reflect-any

    CRITICAL  Arbitrary origin reflected in Access-Control-Allow-Origin  [reflect-arbitrary]
     Request:  Origin: https://7an5c1w201.example.net
     Response: HTTP 200
               Access-Control-Allow-Origin: https://7an5c1w201.example.net
               Access-Control-Allow-Credentials: true
     Why:         The server echoes whatever Origin it is given. Any web page
                  on the internet can therefore read this endpoint's responses
                  from a victim's browser. With
                  Access-Control-Allow-Credentials: true the read happens with
                  the victim's cookies attached, which turns every
                  authenticated response into attacker-readable data.
     Remediation: Do not echo the request Origin. Compare it against an
                  explicit allowlist of exact origin strings and emit
                  Access-Control-Allow-Origin only on an exact match; omit the
                  header entirely otherwise.
     Reference:   https://www.cross-origin.com/server-side-cors-configuration-header-management/cors-security-auditing/wildcard-vs-dynamic-origin-reflection-when-to-use-each/

    CRITICAL  The 'null' origin is trusted  [null-origin]
     Request:  Origin: null
     Response: HTTP 200
               Access-Control-Allow-Origin: null
               Access-Control-Allow-Credentials: true
     ...

    HIGH  Any subdomain of the target domain is trusted  [subdomain-wildcard]
     Request:  Origin: https://mda0o05p47.127.0.0.1
     Response: HTTP 200
               Access-Control-Allow-Origin: https://mda0o05p47.127.0.0.1
               Access-Control-Allow-Credentials: true
     ...

    MEDIUM  Dynamic Access-Control-Allow-Origin without Vary: Origin  [vary-origin-missing]
     ...

-- summary
   1 target(s), 11 finding(s): 7 critical, 1 high, 2 medium, 1 info
   threshold --fail-on high: TRIPPED

$ echo $?
1
```

### A correctly configured endpoint

```console
$ python3 cors-scan https://api.example.com/v1/me --color never --quiet

== https://api.example.com/v1/me
   no CORS misconfigurations detected by this probe suite

-- summary
   1 target(s), 0 finding(s): none
   threshold --fail-on high: not tripped

$ echo $?
0
```

### The wildcard-plus-credentials case, graded honestly

```console
$ python3 cors-scan http://127.0.0.1:8731/wildcard-creds --color never --quiet

    HIGH  Access-Control-Allow-Origin: * sent together with credentials  [wildcard-with-credentials]
     Request:  Origin: (no Origin header)
     Response: HTTP 200
               Access-Control-Allow-Origin: *
               Access-Control-Allow-Credentials: true
     Note:        Graded high rather than critical on purpose: no browser will
                  honour '*' with credentials, so this is a strong
                  misconfiguration signal and a risk to non-browser consumers,
                  not a live browser exploit.
```

### Markdown for a pull request comment

````console
$ python3 cors-scan http://127.0.0.1:8731/null-only --markdown
## CORS misconfiguration scan

Scanned **1** target(s) and found **1** finding(s). Highest severity: **medium**.

| Severity | Count |
| --- | ---: |
| MEDIUM | 1 |

### `http://127.0.0.1:8731/null-only`

<details><summary><strong>MEDIUM</strong> - The 'null' origin is trusted (<code>null-origin</code>)</summary>

```http
Request:  Origin: null
Response: HTTP 200
          Vary: Origin
          Access-Control-Allow-Origin: null
```

**Why it matters.** 'null' is the origin of sandboxed iframes, cross-origin
redirects, file:// documents and some privacy modes...
</details>
````

### Being polite to production

```sh
python3 cors-scan --targets-file endpoints.txt \
  --concurrency 2 --delay 0.5 --timeout 15 --fail-on medium
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed; no finding at or above `--fail-on`. |
| `1` | Scan completed; at least one finding at or above `--fail-on`. |
| `2` | Usage error, unreadable `--targets-file`/`--openapi`, unwritable `--output`, or **every** target unreachable. |

A target that fails while others succeed does not produce exit 2: it is
reported as `unreachable` in the report and the scan continues. Only a total
failure is an error, because that usually means the network, not the target.

## Output formats

**Text** (default) is written for a human reading a terminal: severity badge,
exact evidence, why it matters, what to change, and a reference link.

**JSON** (`--json`) has a stable shape:

```json
{
  "tool": "cors-misconfig-scanner",
  "version": "1.0.0",
  "generated_at": "2026-07-19T10:04:11Z",
  "fail_on": "high",
  "summary": {
    "targets": 1,
    "findings": 11,
    "by_severity": {"info": 1, "low": 0, "medium": 2, "high": 1, "critical": 7},
    "highest_severity": "critical",
    "threshold_tripped": true,
    "targets_with_errors": 0
  },
  "results": [
    {
      "target": "https://api.example.com/v1/me",
      "error": null,
      "findings": [
        {
          "id": "reflect-arbitrary",
          "severity": "critical",
          "title": "Arbitrary origin reflected in Access-Control-Allow-Origin",
          "target": "https://api.example.com/v1/me",
          "origin_sent": "https://7an5c1w201.example.net",
          "evidence": {
            "request_origin": "https://7an5c1w201.example.net",
            "response_status": 200,
            "response_headers": [
              ["Access-Control-Allow-Origin", "https://7an5c1w201.example.net"],
              ["Access-Control-Allow-Credentials", "true"]
            ]
          },
          "why_it_matters": "...",
          "remediation": "...",
          "reference": "https://www.cross-origin.com/...",
          "note": null
        }
      ]
    }
  ]
}
```

Add `--include-probes` to get every raw probe response, including the ones that
produced no finding — useful when you are arguing with a CDN.

**SARIF** (`--sarif`) is SARIF 2.1.0 with one rule per finding type, `helpUri`
pointing at the explanation, `partialFingerprints` so GitHub can track a finding
across runs, and severity mapped as: critical and high to `error`, medium to
`warning`, low and info to `note`.

**Markdown** (`--markdown`) collapses each finding into a `<details>` block, so
a scan of twenty endpoints stays readable as a PR comment.

## CI integration and the GitHub Action

The repository is itself a composite GitHub Action. It uses the `python3`
already present on GitHub-hosted runners, so there is no setup step and no
dependency installation.

```yaml
- name: Check out the scanner
  uses: actions/checkout@v4
  with:
    repository: cross-origin-com/cors-misconfig-scanner
    path: cors-misconfig-scanner

- name: Scan our own API
  id: cors
  uses: ./cors-misconfig-scanner
  with:
    targets: https://api.example.com/v1/status https://api.example.com/v1/me
    fail-on: high
    format: sarif
    delay: "0.2"
    continue-on-findings: "true"

- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.cors.outputs.report-file }}
    category: cors-misconfig-scanner
```

### Action inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `targets` | `""` | Whitespace-separated URLs. |
| `targets-file` | `""` | Path to a targets file in your repository. |
| `openapi` / `openapi-base` | `""` | OpenAPI JSON document and its base URL. |
| `fail-on` | `high` | Severity that fails the step. |
| `format` | `sarif` | `text`, `json`, `sarif` or `markdown` for the report file. |
| `output` | `cors-scan-report` | Report path without extension; the extension follows `format`. |
| `concurrency` / `delay` / `timeout` / `retries` | `4` / `0` / `10` / `1` | Rate control. |
| `preflight` | `false` | Also send `OPTIONS` preflights. |
| `job-summary` | `true` | Append a Markdown report to the job summary. |
| `continue-on-findings` | `false` | Report without failing the step, so later steps (SARIF upload) still run. |

### Action outputs

| Output | Meaning |
| --- | --- |
| `report-file` | Path of the generated report. |
| `exit-code` | `0`, `1` or `2` from the scanner. |
| `findings` | Total findings across all targets. |
| `highest-severity` | Highest severity seen, or `none`. |

The action always writes `<output>.summary.json` and `<output>.summary.md`
alongside the main report, rendered from the same scan — no target is requested
twice to produce them.

Two workflows ship with the repository:

- `.github/workflows/ci.yml` — the self-test. Runs the unit suite on Python 3.9
  through 3.13 with zero dependencies, checks the CLI starts, then runs the
  composite action against a deliberately vulnerable server started inside the
  job and asserts the expected finding is reported.
- `.github/workflows/example-scan.yml` — a copy-pasteable scanning workflow,
  **disabled by default** (`workflow_dispatch` only), because scanning should be
  a deliberate act.

## Limitations and what it deliberately does not do

- **It does not exploit anything.** It reads headers. It will not demonstrate
  data exfiltration, and it contains no code that could.
- **It never authenticates.** Findings are therefore about the CORS layer as it
  behaves for an anonymous client. If your gateway emits different CORS headers
  for authenticated requests, scan an endpoint that is reachable anonymously, or
  reproduce manually with an authenticated client.
- **YAML OpenAPI documents are not supported.** A hand-rolled YAML parser would
  silently mis-read real documents; a correct one is a dependency. The scanner
  says so and stops. Convert to JSON first.
- **Path parameters are guessed.** `--openapi` substitutes `1` for `{id}`. If
  your routing rejects that before the CORS layer runs, scan concrete URLs
  instead.
- **Redirects are not followed.** A target that 301s elsewhere is reported on
  the basis of the 301's own headers. Scan the final URL.
- **It reads one response per probe.** Servers that vary CORS headers by method,
  content type, path segment or time of day need more than one run; `--method`
  and `--preflight` help.
- **It does not check `Access-Control-Allow-Headers`, `-Methods`, `-Max-Age` or
  `-Expose-Headers` for policy.** Those matter for correctness and performance
  rather than for origin trust, and grading them needs to know your application.
- **It is not a WAF/CDN oracle.** Some edges answer probes themselves and never
  reach your origin server. Confirm findings against the origin directly when
  the two disagree.
- **No proxy support and no rate-limit backoff beyond `--delay`/`--retries`.**

## False positives and how to triage them

Every finding carries verbatim evidence precisely so you can check it in about
thirty seconds. Reproduce any finding by hand:

```sh
curl -sSI -H 'Origin: https://api.example.com.attacker.tld' https://api.example.com/v1/me
```

If the `Access-Control-Allow-Origin` in that response equals the origin you
sent, the finding is real.

Common genuine-but-uninteresting cases:

- **`wildcard-acao` on a genuinely public endpoint.** Intended. Confirm the
  response body does not depend on who is asking, then ignore it — it is
  reported at `info` and never trips the default threshold.
- **`port-confusion` or `subdomain-wildcard` on an internal-only host.** Still
  worth fixing, but the prerequisite may be unreachable in your topology. The
  severities already reflect that they need a further step.
- **A CDN or WAF answering instead of your application.** The headers are real
  but they are the edge's, not the origin's. Scan the origin hostname directly
  to see which layer produces them.
- **An endpoint that echoes `Origin` only for methods you do not scan.** Add
  `--method POST` or `--preflight`.

Cases that are the scanner being conservative rather than wrong:

- **`vary-origin-missing` where nothing caches.** The header still costs
  nothing and protects you from the day something does.
- **Reflection without credentials on an anonymous public API.** Graded
  `medium`, not critical, exactly because the impact depends on whether the
  data is public. If it is, close it as accepted risk.

If you find a case the engine grades wrongly, the `--json` output plus the
response headers is everything needed to fix the rule — see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Python API

The package is importable and the analysis engine is pure, so you can drive it
from your own code:

```python
from cors_scanner.scanner import Scanner

scanner = Scanner(concurrency=2, delay=0.2, timeout=10)
results = scanner.scan(["https://api.example.com/v1/me"])

for result in results:
    for finding in result.findings:
        print(finding.severity, finding.id, finding.origin_sent)
```

Useful surface:

- `cors_scanner.origins.generate_probe_origins(url, rand=None)` — the probe list.
- `cors_scanner.engine.analyse(target, probe_results)` — pure grading over
  `(ProbeOrigin, Response)` pairs; no I/O, easy to test.
- `cors_scanner.engine.rule_catalogue()` — the rubric as data.
- `cors_scanner.report.render_json / render_sarif / render_markdown / render_text`.
- `cors_scanner.scanner.summarise(results, fail_on)` — counts, worst severity,
  error flag, threshold flag.

## Repository layout

```
cors-scan                    executable CLI entry point
cors_scanner/
  __init__.py                version
  cli.py                     argument parsing, banner, exit codes
  scanner.py                 orchestration and concurrency
  origins.py                 origin mutation generator
  http_client.py             urllib client: no credentials, no redirects
  engine.py                  finding model, rule table, severity logic
  report.py                  text, JSON, SARIF and Markdown renderers
  openapi.py                 targets file and OpenAPI JSON reader
  references.py              reference links
tests/
  test_origins.py            probe generation
  test_engine.py             severity model against synthetic responses
  test_cli.py                target loading, OpenAPI, CLI plumbing
  test_e2e.py                live localhost server, SARIF structure
action.yml                   composite GitHub Action
.github/workflows/ci.yml     self-test, Python 3.9-3.13, zero deps
.github/workflows/example-scan.yml  disabled example scan workflow
```

Run the tests:

```sh
python3 -m unittest discover -s tests -v
```

They need no network access beyond loopback: the end-to-end tests start an
`http.server` on `127.0.0.1` with deliberately broken CORS handlers and assert
the exact set of findings the scanner reports for each.

## Further reading

Background on the mechanics behind each finding, from cross-origin.com, a
technical reference on CORS, preflight mechanics and browser security
boundaries:

- [CORS security audit checklist](https://www.cross-origin.com/server-side-cors-configuration-header-management/cors-security-auditing/cors-security-audit-checklist/)
- [Wildcard vs dynamic origin reflection: when to use each](https://www.cross-origin.com/server-side-cors-configuration-header-management/cors-security-auditing/wildcard-vs-dynamic-origin-reflection-when-to-use-each/)
- [Origin matching rules and validation](https://www.cross-origin.com/core-cors-mechanics-same-origin-policy-fundamentals/origin-matching-rules-validation/)
- [How browsers evaluate the same-origin policy](https://www.cross-origin.com/core-cors-mechanics-same-origin-policy-fundamentals/origin-matching-rules-validation/how-browsers-evaluate-same-origin-policy/)
- [Understanding Access-Control-Allow-Credentials](https://www.cross-origin.com/core-cors-mechanics-same-origin-policy-fundamentals/credential-sharing-security-boundaries/understanding-access-control-allow-credentials/)
- [Handling the Vary: Origin header correctly](https://www.cross-origin.com/server-side-cors-configuration-header-management/access-control-header-directives/handling-vary-origin-header-correctly/)
- [Wildcard risks and mitigation](https://www.cross-origin.com/server-side-cors-configuration-header-management/wildcard-risks-mitigation/)
- [Express.js dynamic origin allowlist implementation](https://www.cross-origin.com/server-side-cors-configuration-header-management/dynamic-origin-validation-patterns/expressjs-dynamic-origin-allowlist-implementation/)
- [Configuring CORS in nginx for multiple origins](https://www.cross-origin.com/server-side-cors-configuration-header-management/dynamic-origin-validation-patterns/configuring-cors-in-nginx-for-multiple-origins/)
- [Credential sync across subdomains](https://www.cross-origin.com/server-side-cors-configuration-header-management/credential-sync-across-subdomains/)
- [Fixing a duplicate Access-Control-Allow-Origin header](https://www.cross-origin.com/cross-origin-debugging-error-diagnosis/proxy-layer-cors-troubleshooting/fixing-duplicate-access-control-allow-origin-header/)
- [Simulating a preflight with curl OPTIONS](https://www.cross-origin.com/cross-origin-debugging-error-diagnosis/curl-cors-reproduction/simulating-preflight-with-curl-options/)
- [Why localhost and 127.0.0.1 are different origins](https://www.cross-origin.com/core-cors-mechanics-same-origin-policy-fundamentals/origin-matching-rules-validation/why-localhost-and-127-0-0-1-are-different-origins/)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The short version: standard library
only, read-only probing, and every new rule ships with a test that pins its
severity both with and without credentials.

## Licence

MIT — see [LICENSE](LICENSE).

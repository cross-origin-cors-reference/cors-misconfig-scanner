# Contributing

Thanks for helping improve the scanner. A few ground rules keep it useful.

## Non-negotiables

- **Standard library only.** Python 3.9+ with nothing to install. If a change
  needs a package, it does not belong here.
- **Read-only probing.** New probes may send a mutated `Origin` header and read
  the response. They must never send credentials, follow redirects, write data,
  guess secrets, or do anything an operator would be unhappy to find in their
  access log.
- **Every finding earns its severity.** If you add a rule, add the rubric entry
  to `cors_scanner/engine.py`, the README table, and a test that pins the
  severity both with and without `Access-Control-Allow-Credentials: true`.
- **No emoji** in code, output or documentation.

## Working on it

```sh
git clone <your fork>
cd cors-misconfig-scanner
python3 -m unittest discover -s tests -v
```

There is no build step and no linter config to satisfy; keep the style of the
surrounding code (4-space indent, explicit names, docstrings that say why).

## Adding a probe

1. Emit the origin from `generate_probe_origins()` in `cors_scanner/origins.py`.
   Skip the probe rather than emitting a nonsense origin when it cannot apply
   to a target (see how `scheme-downgrade` is skipped for plaintext targets).
2. Add a matching entry to `RULES` in `cors_scanner/engine.py` with `title`,
   `why`, `remediation`, `reference` and both severities.
3. Add a handler to the local test server in `tests/test_e2e.py` that exhibits
   exactly the bug your probe detects, and assert the finding set.
4. Document the probe in the README's probe table.

## Reporting a false positive

Open an issue with the target's response headers (redact hostnames if you must,
but keep the CORS headers verbatim) and the `--json` output. Header evidence is
what makes a false positive diagnosable.

## Reporting a security issue in the scanner itself

Open a normal issue; the tool has no server component and no secret material,
so there is nothing that needs private disclosure.

By contributing you agree your work is licensed under the MIT licence in
`LICENSE`.

"""Regression tests for the composite GitHub Action's shell script.

GitHub runs `shell: bash` composite steps as

    bash --noprofile --norc -eo pipefail {0}

The `-e` is supplied by the runner, not by the script, and a `set -uo pipefail`
inside the script does not cancel it. That combination once broke this action:
the scanner exits 1 by design to report findings, `-e` aborted the step on that
exit before the code could be captured, and the step died with no output and no
outputs written -- so `continue-on-findings` never applied.

These tests execute the real `run:` block from action.yml under the runner's
exact bash flags, so that failure mode cannot come back unnoticed.
"""

import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
ACTION_YML = REPO_ROOT / "action.yml"

# The exact flags the GitHub Actions runner uses for `shell: bash`.
RUNNER_BASH = ["bash", "--noprofile", "--norc", "-eo", "pipefail"]


def extract_run_block(text):
    """Pull the `run: |` script body out of action.yml and dedent it.

    Deliberately a small hand-rolled parser rather than a YAML dependency --
    this project is stdlib-only.
    """
    marker = "      run: |\n"
    if marker not in text:
        raise AssertionError("action.yml no longer has a 'run: |' block at the expected indent")
    body = text.split(marker, 1)[1]
    lines = []
    for line in body.split("\n"):
        if line.strip() and not line.startswith(" " * 8):
            break  # dedented past the block: the script has ended
        lines.append(line[8:])
    return "\n".join(lines)


class ReflectingHandler(BaseHTTPRequestHandler):
    """Reflects any Origin and allows credentials: a critical misconfiguration."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        origin = self.headers.get("Origin")
        body = b"{}"
        self.send_response(200)
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_OPTIONS = do_GET


@unittest.skipIf(shutil.which("bash") is None, "bash is not available")
class ActionScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), ReflectingHandler)
        cls.target = "http://127.0.0.1:%d/api" % cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.script = extract_run_block(ACTION_YML.read_text())

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def run_action(self, **overrides):
        """Run the action script the way the runner would; return (proc, outputs, summary)."""
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)

        gh_output = os.path.join(tmp, "gh_output")
        gh_summary = os.path.join(tmp, "gh_summary")
        open(gh_output, "w").close()
        open(gh_summary, "w").close()

        env = dict(os.environ)
        env.update(
            INPUT_TARGETS=self.target,
            INPUT_TARGETS_FILE="",
            INPUT_OPENAPI="",
            INPUT_OPENAPI_BASE="",
            INPUT_FAIL_ON="critical",
            INPUT_FORMAT="sarif",
            INPUT_OUTPUT=os.path.join(tmp, "report"),
            INPUT_CONCURRENCY="4",
            INPUT_DELAY="0",
            INPUT_TIMEOUT="10",
            INPUT_RETRIES="1",
            INPUT_PREFLIGHT="false",
            INPUT_JOB_SUMMARY="true",
            INPUT_CONTINUE="true",
            ACTION_PATH=str(REPO_ROOT) + "/./",
            CORS_SCAN_NO_BANNER="1",
            GITHUB_OUTPUT=gh_output,
            GITHUB_STEP_SUMMARY=gh_summary,
        )
        env.update(overrides)

        script_path = os.path.join(tmp, "action.sh")
        with open(script_path, "w") as fh:
            fh.write(self.script)

        proc = subprocess.run(
            RUNNER_BASH + [script_path],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        outputs = {}
        with open(gh_output) as fh:
            for line in fh:
                if "=" in line:
                    key, _, value = line.strip().partition("=")
                    outputs[key] = value
        with open(gh_summary) as fh:
            summary = fh.read()
        return proc, outputs, summary

    def test_findings_do_not_abort_the_step_before_outputs_are_written(self):
        """The regression: -e must not kill the step on the scanner's exit 1."""
        proc, outputs, _ = self.run_action(INPUT_CONTINUE="true")

        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertEqual(outputs.get("exit-code"), "1")
        self.assertEqual(outputs.get("highest-severity"), "critical")
        self.assertGreater(int(outputs.get("findings", "0")), 0)
        self.assertIn("cors-scan finished", proc.stdout)

    def test_continue_on_findings_false_fails_the_step_but_still_reports(self):
        proc, outputs, _ = self.run_action(INPUT_CONTINUE="false")

        self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
        # Outputs must still be populated -- the step fails *after* reporting.
        self.assertEqual(outputs.get("exit-code"), "1")
        self.assertGreater(int(outputs.get("findings", "0")), 0)
        self.assertIn("::error::", proc.stdout)

    def test_job_summary_is_written(self):
        _, _, summary = self.run_action()

        self.assertIn("CORS misconfiguration scan", summary)
        self.assertIn("critical", summary)

    def test_report_file_output_points_at_a_real_sarif_document(self):
        _, outputs, _ = self.run_action()

        report_file = outputs.get("report-file")
        self.assertTrue(report_file and os.path.isfile(report_file))
        with open(report_file) as fh:
            doc = json.load(fh)
        self.assertEqual(doc.get("version"), "2.1.0")
        self.assertTrue(doc["runs"][0]["results"])

    def test_unreachable_target_surfaces_as_exit_two(self):
        """Scanner exit 2 must fail the step even when continue-on-findings is set:
        continue-on-findings forgives findings, not a scan that could not run."""
        proc, _, _ = self.run_action(
            INPUT_TARGETS="http://127.0.0.1:1/nothing-listens-here",
            INPUT_CONTINUE="true",
        )

        self.assertEqual(proc.returncode, 2, msg=proc.stdout + proc.stderr)
        self.assertIn("::error::", proc.stdout + proc.stderr)

    def test_unknown_format_is_rejected_with_exit_two(self):
        proc, _, _ = self.run_action(INPUT_FORMAT="xml")

        self.assertEqual(proc.returncode, 2)
        self.assertIn("unknown format", proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()

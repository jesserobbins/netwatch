"""The demo result renders as a human summary on a terminal; JSON paths stay byte-shaped."""
import contextlib
import io
import json
import unittest
from unittest import mock

from netwatch import cli
from netwatch.demo import demo


DEMO_RESULT = {
    "synthetic": True, "network": False, "native_updates": False,
    "initial_findings": 1,
    "result": {"plan": 1, "status": "applied", "package_state_changed": True,
               "remaining_findings": [], "advisory_check_ok": True,
               "coverage": None, "runtime": "Not verified. Check running services and restart/reboot requirements before declaring remediation complete."},
    "events": 6, "temporary_state_removed_on_return": True,
}


class FakeTTY(io.StringIO):
    def isatty(self):
        return True


def run(argv, stdout=None):
    out = stdout if stdout is not None else io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class RenderDemoSummaryTests(unittest.TestCase):
    def test_first_line_says_demo_and_simulated(self):
        lines = cli.render_demo_summary(DEMO_RESULT)
        self.assertTrue(lines)
        first = lines[0].lower()
        self.assertIn("demo", first)
        self.assertIn("simulated", first)

    def test_a_line_names_the_applied_plan_status(self):
        lines = cli.render_demo_summary(DEMO_RESULT)
        self.assertTrue(any("plan 1" in line.lower() and "applied" in line.lower()
                            for line in lines), lines)

    def test_the_closing_line_says_no_state_was_kept(self):
        lines = cli.render_demo_summary(DEMO_RESULT)
        self.assertIn("no state was kept", lines[-1].lower())

    def test_the_result_dict_is_not_mutated(self):
        before = json.dumps(json.loads(json.dumps(DEMO_RESULT)), sort_keys=True)
        cli.render_demo_summary(DEMO_RESULT)
        self.assertEqual(json.dumps(DEMO_RESULT, sort_keys=True), before)


class DemoDispatchTests(unittest.TestCase):
    def test_json_stdout_stays_the_demo_object_without_summary_lines(self):
        with mock.patch("netwatch.demo.demo", return_value=DEMO_RESULT):
            code, out, err = run(["--json", "demo"])
        self.assertEqual(code, 0)
        parsed = json.loads(out)
        self.assertTrue(parsed["synthetic"])
        self.assertNotIn("simulated", out)

    def test_a_terminal_gets_the_summary_not_the_json_blob(self):
        tty = FakeTTY()
        with mock.patch("netwatch.demo.demo", return_value=DEMO_RESULT):
            code, out, err = run(["demo"], stdout=tty)
        self.assertEqual(code, 0)
        self.assertIn("simulated", out)
        self.assertNotIn('"synthetic"', out)


if __name__ == "__main__":
    unittest.main()

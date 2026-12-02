import unittest

from netwatch import adapters, inuse
from netwatch.core import Error

PREFIX = "/opt/homebrew"
PS = """  PID STARTED                      COMM
  501 Mon Dec  1 08:12:03 2026     /opt/homebrew/Cellar/openssl@3/3.5.0/bin/openssl
  700 Mon Dec  1 08:12:03 2026     /Users/example/.local/share/uv/tools/ruff/bin/python
"""
LAUNCHCTL = """PID\tStatus\tLabel
501\t0\tcom.example.svc
"""
RUFF = "/Users/example/.local/share/uv/tools/ruff"


def runner(outputs, calls=None):
    calls = calls if calls is not None else []

    def run(t, argv, *, ok=(0,), timeout=120):
        calls.append(argv[0])
        value = outputs.get(argv[0])
        if value is None:
            raise Error("command unavailable: " + argv[0])
        if isinstance(value, Exception):
            raise value
        return value

    run.calls = calls
    return run


def keg():
    return {"name": "openssl@3", "version": "3.5.0", "ecosystem": "Homebrew"}


def finding():
    return {"package": "openssl@3", "installed": "3.5.0", "state": "affected", "advisory": "OSV-1",
            "fix_versions": ["3.5.2"]}


class EnvelopeTests(unittest.TestCase):
    def test_both_reads_answering_is_observed(self):
        section = inuse.observe({"host": "local", "kind": "brew"}, [keg()], [finding()],
                                targets=[{"realpath": RUFF, "name": "ruff-tool", "bound": True}],
                                prefix=PREFIX, runner=runner({"ps": PS, "launchctl": LAUNCHCTL}))
        self.assertEqual(section["state"], "observed")
        self.assertEqual(section["source"], "ps+launchctl")
        self.assertTrue(section["errors"] == [])
        self.assertEqual({item["kind"] for item in section["items"]}, {"process"})
        self.assertEqual(len(section["items"]), 2)
        self.assertTrue(section["observed_at"])

    def test_one_read_failing_is_partial(self):
        section = inuse.observe({"host": "local", "kind": "brew"}, [keg()], [finding()],
                                prefix=PREFIX,
                                runner=runner({"launchctl": LAUNCHCTL, "ps": Error("ps refused")}))
        self.assertEqual(section["state"], "partial")
        self.assertTrue(any("ps" in error for error in section["errors"]))

    def test_no_read_answering_is_unavailable(self):
        section = inuse.observe({"host": "local", "kind": "ubuntu"}, [], [finding()], prefix=PREFIX,
                                runner=runner({}))
        self.assertEqual(section["state"], "unavailable")
        self.assertEqual(section["items"], [])
        self.assertEqual(len(section["errors"]), 2)

    def test_the_clause_lives_in_the_renderer_not_the_envelope(self):
        section = inuse.observe({"host": "local", "kind": "ubuntu"}, [], [finding()], prefix=PREFIX,
                                runner=runner({}))
        self.assertNotIn(inuse.UNAVAILABLE_CLAUSE, repr(section))
        self.assertIn(inuse.UNAVAILABLE_CLAUSE, " ".join(inuse.render_lines(section)))

    def test_a_report_with_no_affected_package_reads_nothing(self):
        calls = []
        section = inuse.observe({"host": "local", "kind": "brew"}, [keg()], [],
                                prefix=PREFIX, runner=runner({"ps": PS, "launchctl": LAUNCHCTL}, calls))
        self.assertIsNone(section)
        self.assertEqual(calls, [])

    def test_a_reading_that_is_not_affected_is_not_observed(self):
        unknown = dict(finding(), state="unknown")
        section = inuse.observe({"host": "local", "kind": "brew"}, [keg()], [unknown],
                                prefix=PREFIX, runner=runner({"ps": PS, "launchctl": LAUNCHCTL}))
        self.assertIsNone(section)


class RenderTests(unittest.TestCase):
    def section(self):
        return inuse.observe({"host": "local", "kind": "brew"}, [keg()], [finding()], prefix=PREFIX,
                             runner=runner({"ps": PS, "launchctl": LAUNCHCTL}))

    def test_the_summary_names_what_was_observed(self):
        lines = inuse.render_lines(self.section())
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("in use: "))
        self.assertIn("observed", lines[0])

    def test_a_group_shows_the_job_and_what_to_restart(self):
        lines = inuse.lines_for(self.section(), "openssl@3", "3.5.0")
        self.assertTrue(any("com.example.svc" in line for line in lines), lines)
        self.assertTrue(any(line.strip().startswith("after upgrade: restart com.example.svc") for line in lines), lines)

    def test_a_process_with_no_job_shows_a_pid_and_no_restart_line(self):
        section = inuse.observe({"host": "local", "kind": "brew"}, [keg()], [finding()],
                                prefix=PREFIX, runner=runner({"ps": PS, "launchctl": "\n"}))
        lines = inuse.lines_for(section, "openssl@3", "3.5.0")
        self.assertTrue(any("pid 501" in line for line in lines), lines)
        self.assertFalse(any("restart" in line for line in lines), lines)

    def test_another_package_gets_no_lines(self):
        self.assertEqual(inuse.lines_for(self.section(), "curl", "8.0.0"), [])

    def test_an_unavailable_section_says_so(self):
        section = inuse.observe({"host": "local", "kind": "ubuntu"}, [], [finding()], prefix=PREFIX,
                                runner=runner({}))
        lines = inuse.render_lines(section)
        self.assertIn("unavailable", lines[0])
        self.assertIn(inuse.UNAVAILABLE_CLAUSE, lines[0])


if __name__ == "__main__":
    unittest.main()

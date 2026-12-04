import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from netwatch import adapters, cli, workflow
from netwatch.core import canonical
from netwatch.demo import DemoRunner, NOTICE
from netwatch.store import Store


def run(argv, **kwargs):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        try:
            code = cli.main(argv, **kwargs)
        except SystemExit as exc:
            code = exc.code or 0
    return code, out.getvalue()


class LoopByDefaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "state.db"

    def test_without_a_database_it_offers_to_configure(self):
        code, text = run(["--db", str(self.path)])
        self.assertEqual(code, 0)
        self.assertIn("No environments are registered yet", text)
        self.assertIn("netwatch scan", text)
        self.assertIn("netwatch add", text)
        self.assertFalse(self.path.exists(), "onboarding must not create state")

    def test_a_database_with_no_target_offers_to_configure(self):
        Store(self.path).close()
        code, text = run(["--db", str(self.path)])
        self.assertIn("No environments are registered yet", text)

    def test_no_prompt_when_stdin_is_not_a_terminal(self):
        code, text = run(["--db", str(self.path)])
        self.assertNotIn("[y/N]", text)

    def test_empty_status_ends_with_the_onboarding_pointer(self):
        Store(self.path).close()
        code, text = run(["--db", str(self.path), "status"])
        self.assertEqual(code, 0)
        self.assertIn("No environments are registered yet", text)
        self.assertIn("netwatch scan", text)

    def test_empty_history_also_gets_the_onboarding_pointer(self):
        Store(self.path).close()
        code, text = run(["--db", str(self.path), "history"])
        self.assertEqual(code, 0)
        self.assertIn("No environments are registered yet", text)
        self.assertIn("netwatch scan", text)

    def test_an_empty_history_page_on_a_populated_store_is_not_first_run(self):
        store = Store(self.path)
        t = adapters.target("host", "ubuntu")
        store.add_target(t["kind"], t)
        store.close()
        code, text = run(["--db", str(self.path), "history", "--since", "999999"])
        self.assertEqual(code, 0)
        self.assertNotIn("No environments are registered yet", text)
        self.assertNotIn("netwatch scan", text)

    def test_a_name_with_no_events_on_a_populated_store_is_not_first_run(self):
        store = Store(self.path)
        t = adapters.target("host", "ubuntu")
        store.add_target(t["kind"], t)
        store.close()
        code, text = run(["--db", str(self.path), "history", "--name", "typo"])
        self.assertEqual(code, 0)
        self.assertNotIn("No environments are registered yet", text)

    def test_empty_status_on_a_populated_store_is_not_first_run(self):
        store = Store(self.path)
        t = adapters.target("host", "ubuntu")
        store.add_target(t["kind"], t)
        store.close()
        code, text = run(["--db", str(self.path), "status"])
        self.assertEqual(code, 0)
        self.assertNotIn("No environments are registered yet", text)

    def test_json_status_stdout_is_exactly_the_empty_list(self):
        Store(self.path).close()
        code, text = run(["--db", str(self.path), "--json", "status"])
        self.assertEqual(code, 0)
        self.assertEqual(text.strip(), "[]")
        self.assertEqual(json.loads(text), [])

    def test_json_history_stdout_is_exactly_the_empty_object(self):
        Store(self.path).close()
        code, text = run(["--db", str(self.path), "--json", "history"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(text)["events"], [])

    def test_it_runs_the_loop_against_a_registered_target(self):
        store = Store(self.path)
        t = adapters.target("host", "ubuntu")
        store.add_target(t["kind"], t)
        store.close()
        code, text = run(["--db", str(self.path)], runner=DemoRunner(),
                         request=lambda url, body=None: canonical(NOTICE))
        self.assertIn("host", text)
        store = Store(self.path)
        rows = store.db.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        store.close()
        self.assertEqual(rows, 1, "the bare command must have checked the target")

    def test_the_loop_names_the_next_step(self):
        store = Store(self.path)
        t = adapters.target("host", "ubuntu")
        store.add_target(t["kind"], t)
        store.close()
        code, text = run(["--db", str(self.path)], runner=DemoRunner(),
                         request=lambda url, body=None: canonical(NOTICE))
        self.assertIn("netwatch preview host", text)

    def test_it_explains_what_it_is_about_to_do_before_it_starts(self):
        store = Store(self.path)
        t = adapters.target("host", "ubuntu")
        store.add_target(t["kind"], t)
        store.close()
        errors = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
            cli.main(["--db", str(self.path)], runner=DemoRunner(),
                     request=lambda url, body=None: canonical(NOTICE))
        first = errors.getvalue().splitlines()[0]
        self.assertIn("every registered environment", first)
        self.assertIn("contacts", first)

    def test_the_opening_line_says_how_many_and_how_to_stop_it(self):
        store = Store(self.path)
        for name in ("one", "two"):
            t = adapters.target(name, "ubuntu")
            store.add_target(t["kind"], t)
        store.close()
        errors = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
            cli.main(["--db", str(self.path)], runner=DemoRunner(),
                     request=lambda url, body=None: canonical(NOTICE))
        first = errors.getvalue().splitlines()[0]
        self.assertIn("2 environments", first)
        self.assertIn("--quiet", first)

    def test_the_opening_line_says_what_it_is_doing_while_it_works(self):
        store = Store(self.path)
        t = adapters.target("host", "ubuntu")
        store.add_target(t["kind"], t)
        store.close()
        errors = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
            cli.main(["--db", str(self.path)], runner=DemoRunner(),
                     request=lambda url, body=None: canonical(NOTICE))
        self.assertIn("checking host", errors.getvalue())
        self.assertIn("checked host", errors.getvalue())

    def test_quiet_suppresses_the_progress_lines(self):
        store = Store(self.path)
        t = adapters.target("host", "ubuntu")
        store.add_target(t["kind"], t)
        store.close()
        errors = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
            cli.main(["--db", str(self.path), "check", "--quiet"], runner=DemoRunner(),
                     request=lambda url, body=None: canonical(NOTICE))
        self.assertEqual(errors.getvalue(), "")

    def test_json_stays_clean_with_progress_on_stderr(self):
        store = Store(self.path)
        t = adapters.target("host", "ubuntu")
        store.add_target(t["kind"], t)
        store.close()
        out, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(errors):
            cli.main(["--db", str(self.path), "--json"], runner=DemoRunner(),
                     request=lambda url, body=None: canonical(NOTICE))
        json.loads(out.getvalue())
        self.assertIn("checking host", errors.getvalue())

    def test_the_overview_is_still_reachable(self):
        code, text = run(["overview"])
        self.assertEqual(code, 0)
        self.assertIn("The loop", text)


if __name__ == "__main__":
    unittest.main()

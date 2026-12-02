import contextlib
import io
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

    def test_the_overview_is_still_reachable(self):
        code, text = run(["overview"])
        self.assertEqual(code, 0)
        self.assertIn("The loop", text)


if __name__ == "__main__":
    unittest.main()

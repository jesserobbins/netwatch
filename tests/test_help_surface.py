import contextlib
import io
import re
import unittest
from pathlib import Path

from netwatch import cli

ROOT = Path(__file__).resolve().parent.parent
DOCS = ["README.md", "docs/USAGE.md", "docs/MACOS.md", "docs/netwatch.1"]


def long_options(parser):
    names = set()
    for action in parser._actions:
        names.update(option for option in action.option_strings if option.startswith("--"))
        if hasattr(action, "choices") and action.choices:
            for sub in action.choices.values():
                for inner in sub._actions:
                    names.update(option for option in inner.option_strings if option.startswith("--"))
    return names


def run(argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        try:
            code = cli.main(argv)
        except SystemExit as exc:
            code = exc.code or 0
    return code, out.getvalue()


class HelpSurfaceTests(unittest.TestCase):
    def test_every_option_in_the_parser_is_in_the_man_page(self):
        # roff escapes the hyphens, so compare against the rendered spelling.
        text = (ROOT / "docs/netwatch.1").read_text().replace("\\-", "-")
        missing = sorted(option for option in long_options(cli.parser()) if option not in text)
        self.assertEqual(missing, [], "options a reader cannot find in the man page")

    def test_the_man_page_renders(self):
        import shutil
        import subprocess
        if shutil.which("mandoc") is None:
            self.skipTest("mandoc is not installed")
        result = subprocess.run(["mandoc", "-Tutf8", str(ROOT / "docs/netwatch.1")],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("in-use", result.stdout.replace("\b", ""))

    def test_in_use_is_in_the_command_help(self):
        code, text = run(["check", "--help"])
        self.assertEqual(code, 0)
        self.assertIn("--in-use", text)

    def test_in_use_is_in_the_overview(self):
        code, text = run(["overview"])
        self.assertEqual(code, 0)
        self.assertIn("--in-use", text)

    def test_in_use_is_in_every_document_that_lists_the_flag(self):
        for name in DOCS:
            path = ROOT / name
            text = path.read_text().replace("\\-", "-")
            if "--context" in text:
                self.assertIn("--in-use", text, "%s lists --context but not --in-use" % name)

    def test_the_usage_guide_names_the_flag_in_its_command_table(self):
        text = (ROOT / "docs/USAGE.md").read_text()
        self.assertRegex(text, r"\|\s*`check NAME --in-use`\s*\|")


class TopLevelHelpTests(unittest.TestCase):
    def test_top_level_help_carries_the_pitch(self):
        code, text = run(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("Track environments, security advisories and human-approved updates.", text)

    def test_top_level_help_shows_the_loop(self):
        code, text = run(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("The loop", text)
        for step in ("netwatch scan ~/GitHub --list", "netwatch scan ~/GitHub",
                     "netwatch scan ~/GitHub --register 1 3",
                     "netwatch check", "netwatch preview NAME", "netwatch apply PLAN_ID --yes"):
            self.assertIn(step, text)

    def test_top_level_help_points_at_demo_and_overview(self):
        code, text = run(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("netwatch demo", text)
        self.assertIn("netwatch overview", text)

    def test_top_level_help_lists_every_command(self):
        code, text = run(["--help"])
        self.assertEqual(code, 0)
        for command in ("add", "list", "check", "status", "history", "preview", "apply",
                        "resolve", "demo", "overview", "scan", "report", "targets"):
            self.assertIn(command, text)


EXAMPLES = {
    "scan": "netwatch scan ~/GitHub --list (classify only)",
    "add": "netwatch add laptop brew (a Mac) · netwatch add api uv --path /srv/api (a project)",
    "check": "netwatch check (every target) · netwatch check laptop --in-use (what is running)",
    "preview": "netwatch preview server (save plan, print it)",
    "apply": "netwatch apply PLAN_ID --yes (run what the preview showed)",
    "report": "netwatch report ~/src/some-checkout (one ticket)",
}


class CommandExampleTests(unittest.TestCase):
    def test_each_command_help_carries_its_worked_example(self):
        for command, example in EXAMPLES.items():
            code, text = run([command, "--help"])
            self.assertEqual(code, 0)
            self.assertIn(example, text, "%s --help lacks its worked example" % command)


class LoopSequenceTests(unittest.TestCase):
    """The loop must work when copied: --list stores no run, so registration
    needs a real scan between listing and registering."""

    def test_the_help_loop_sequence_is_the_three_scan_steps(self):
        for text in (run(["--help"])[1], run(["overview"])[1]):
            self.assertIn("netwatch scan ~/GitHub --list            classify what a root contains; touches nothing", text)
            self.assertIn("netwatch scan ~/GitHub                     store the run; writes tickets into repos you own", text)
            self.assertIn("netwatch scan ~/GitHub --register 1 3      register chosen rows as targets", text)
            self.assertNotIn("--register 1 3    register", text)


if __name__ == "__main__":
    unittest.main()

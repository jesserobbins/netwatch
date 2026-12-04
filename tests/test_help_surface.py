import contextlib
import io
import re
import shlex
import unittest
from pathlib import Path
from unittest import mock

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
    "status": "netwatch status laptop --all (cached report, expanded)",
    "history": "netwatch history --name server (changes and attempts)",
    "resolve": "netwatch resolve PLAN_ID --note 'recovered'",
    "targets": "netwatch targets remove old-target",
    "list": "netwatch list (what is registered)",
    "demo": "netwatch demo (no network, no changes)",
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
            self.assertIn("netwatch scan ~/GitHub --list              classify what a root contains; touches nothing", text)
            self.assertIn("netwatch scan ~/GitHub                     store the run; writes tickets into repos you own", text)
            self.assertIn("netwatch scan ~/GitHub --register 1 3      register chosen rows as targets", text)
            self.assertNotIn("--register 1 3    register", text)

    def test_the_loop_columns_align(self):
        """Ragged description columns read as two lists; the loop aligns."""
        for block in (cli.LOOP_HELP, cli.OVERVIEW):
            cols = []
            for line in block.splitlines():
                m = re.match(r"\s+\d\s+(netwatch .*?)\s{2,}(\S.*)$", line)
                if m:
                    cols.append(line.index(m.group(2)))
            self.assertEqual(len(cols), 6, block)
            self.assertEqual(len(set(cols)), 1, block)

    def test_every_loop_surface_teaches_the_storing_scan(self):
        """Man page, empty-state help and the onboarding follow-up all put a
        real scan between --list and --register, or the copied sequence fails."""
        man = (ROOT / "docs/netwatch.1").read_text().replace("\\-", "-")
        man_steps = [line for line in man.splitlines()
                     if line.startswith("netwatch scan ~/GitHub")]
        self.assertEqual(man_steps, ["netwatch scan ~/GitHub --list",
                                     "netwatch scan ~/GitHub",
                                     "netwatch scan ~/GitHub --register 1 3"])
        self.assertIn("six-step loop", man)
        empty = [" ".join(line.split()) for line in cli.EMPTY_STATE_HELP.splitlines()
                 if line.strip().startswith("netwatch scan")]
        self.assertEqual(empty, ["netwatch scan ~/code --list what a root contains; touches nothing",
                                 "netwatch scan ~/code store the run; writes tickets into repos you own",
                                 "netwatch scan ~/code --register 1 register chosen rows as targets"])
        out = io.StringIO()
        with mock.patch.object(cli.scan, "list_only", return_value="0 repos, 0 user-lane, 0 unclassified"), \
             mock.patch("builtins.input", return_value="y"), \
             contextlib.redirect_stdout(out):
            code = cli.onboarding("/tmp/netwatch-loop-surface-test.db", ask=True)
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertLess(text.index("Store the run: netwatch scan <root>"),
                        text.index("netwatch scan <root> --register 1 3"))


class ManPageExampleTests(unittest.TestCase):
    """Every example command in the man page must parse: the page is copy-pasted."""

    # One argv list per example line in docs/netwatch.1, unquoted as a shell
    # would split it. An argument that only parses quoted would fail here.
    EXAMPLES = [
        ["scan", "/home/user/GitHub", "--list"],
        ["scan", "/home/user/GitHub", "--register", "1", "3"],
        ["check"],
        ["preview", "NAME"],
        # The man page writes PLAN_ID as the placeholder; the parser takes an
        # integer, so the parse test substitutes one the way a real operator's
        # shell would pass a real ID.
        ["apply", "7", "--yes"],
        ["add", "laptop", "brew"],
        ["add", "api", "uv", "--path", "/srv/api"],
        ["check", "laptop", "--in-use"],
        ["status", "server"],
        ["history", "--name", "server"],
        ["preview", "server"],
        ["resolve", "7", "--note", "TEXT"],
        ["scan", "/home/user/GitHub", "--list"],
        ["report", "/home/user/src/some-checkout"],
        ["targets", "remove", "server"],
        ["overview"],
        ["demo"],
    ]

    def test_every_man_page_example_parses(self):
        # The argv list is derived from the page itself, so a drifting example
        # fails here instead of silently diverging from this hardcoded list.
        text = (ROOT / "docs/netwatch.1").read_text().replace("\\-", "-")
        examples = []
        for line in text.splitlines():
            stripped = line.strip()
            if re.match(r"netwatch (add|list|check|status|history|preview|apply|resolve"
                        r"|demo|overview|scan|report|targets)\b", stripped):
                examples.append(stripped)
            elif stripped.startswith(("Example:", "Examples:")):
                for piece in stripped.split(":", 1)[1].split(";"):
                    piece = re.sub(r"\s*\((?:[^()]*)\)\.?\s*$", "", piece.strip())
                    piece = piece.rstrip(".").strip()
                    if piece.startswith("netwatch "):
                        examples.append(piece)
        examples = list(dict.fromkeys(examples))
        def as_argv(line):
            argv = shlex.split(line.replace("\\fI", "").replace("\\fR", "")
                               .replace("PLAN_ID", "1").replace("~", "/home/user"))
            # Every extracted line opens with the program name.
            assert argv[0] == "netwatch", line
            return argv[1:]
        # Every command that carries an example on the page stays covered: if the
        # page drops one, or the extraction misses it, this names the gap.
        covered = {as_argv(e)[0] for e in examples}
        self.assertEqual(sorted(covered),
                         ["add", "apply", "check", "demo", "history", "list",
                          "preview", "report", "resolve", "scan", "status", "targets"])
        for example in examples:
            with self.subTest(example=example):
                argv = as_argv(example)
                cli.parser().parse_args(["--db", "/tmp/netwatch-man-test.db"] + argv)


if __name__ == "__main__":
    unittest.main()

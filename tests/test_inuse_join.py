import unittest

from netwatch import inuse

PREFIX = "/opt/homebrew"


def formula(name, version, tap=None, unloadable=False):
    return {"name": name, "version": version, "ecosystem": "Homebrew", "tap": tap,
            "unloadable": unloadable}


def process(pid, exe, started="Mon Dec  1 08:12:03 2026"):
    return {"pid": pid, "exe": exe, "started": started}


class HomebrewJoinTests(unittest.TestCase):
    def test_a_running_keg_names_the_job_that_runs_it(self):
        items = inuse.homebrew_items(
            [formula("openssl@3", "3.5.0")],
            [{"pid": 501, "status": "0", "label": "com.example.svc"}],
            [process(501, PREFIX + "/Cellar/openssl@3/3.5.0/bin/openssl")],
            prefix=PREFIX)
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item["identity"], "openssl@3")
        self.assertEqual(item["package"], {"name": "openssl@3", "version": "3.5.0"})
        self.assertEqual(item["detail"]["label"], "com.example.svc")
        self.assertEqual(item["detail"]["pid"], 501)
        self.assertEqual(item["match"], "bound")

    def test_a_running_keg_with_no_launchd_job_still_reports_the_process(self):
        items = inuse.homebrew_items([formula("openssl@3", "3.5.0")], [],
                                     [process(900, PREFIX + "/Cellar/openssl@3/3.5.0/bin/openssl")],
                                     prefix=PREFIX)
        self.assertEqual(items[0]["detail"]["pid"], 900)
        self.assertIsNone(items[0]["detail"]["label"])

    def test_an_installed_keg_that_is_not_running_produces_nothing(self):
        items = inuse.homebrew_items([formula("openssl@3", "3.5.0")],
                                     [{"pid": None, "status": "0", "label": "com.example.idle"}],
                                     [process(502, "/usr/bin/thing")], prefix=PREFIX)
        self.assertEqual(items, [])

    def test_a_process_outside_the_prefix_is_ignored(self):
        items = inuse.homebrew_items([formula("openssl@3", "3.5.0")], [],
                                     [process(503, "/usr/local/bin/openssl")], prefix=PREFIX)
        self.assertEqual(items, [])

    def test_another_keg_version_is_not_this_finding(self):
        items = inuse.homebrew_items([formula("openssl@3", "3.5.0")], [],
                                     [process(504, PREFIX + "/Cellar/openssl@3/3.4.2/bin/openssl")],
                                     prefix=PREFIX)
        self.assertEqual(items, [])

    def test_a_tap_qualified_keg_keeps_its_tap_identity(self):
        items = inuse.homebrew_items([formula("thing", "1.0", tap="someone/tap/thing")], [],
                                     [process(505, PREFIX + "/Cellar/thing/1.0/bin/thing")],
                                     prefix=PREFIX)
        self.assertEqual(items[0]["identity"], "someone/tap/thing")

    def test_an_unloadable_keg_is_not_attributed(self):
        items = inuse.homebrew_items([formula("thing", "1.0", unloadable=True)], [],
                                     [process(506, PREFIX + "/Cellar/thing/1.0/bin/thing")],
                                     prefix=PREFIX)
        self.assertEqual(items, [])


class VenvJoinTests(unittest.TestCase):
    REALPATH = "/Users/example/.local/share/uv/tools/ruff"

    def test_a_process_out_of_a_bound_venv_is_bound(self):
        targets = [{"realpath": self.REALPATH, "name": "ruff-tool", "bound": True}]
        items = inuse.venv_items(targets, [process(700, self.REALPATH + "/bin/python")])
        self.assertEqual(items[0]["identity"], self.REALPATH)
        self.assertEqual(items[0]["match"], "bound")
        self.assertEqual(items[0]["detail"]["pid"], 700)

    def test_a_process_out_of_a_venv_whose_token_moved_is_unmatched(self):
        targets = [{"realpath": self.REALPATH, "name": "ruff-tool", "bound": False}]
        items = inuse.venv_items(targets, [process(700, self.REALPATH + "/bin/python")])
        self.assertEqual(items[0]["match"], "unmatched")

    def test_a_process_from_a_sibling_directory_is_not_inside_the_venv(self):
        targets = [{"realpath": self.REALPATH, "name": "ruff-tool", "bound": True}]
        items = inuse.venv_items(targets, [process(701, self.REALPATH + "-old/bin/python")])
        self.assertEqual(items, [])

    def test_a_process_outside_every_venv_produces_nothing(self):
        targets = [{"realpath": self.REALPATH, "name": "ruff-tool", "bound": True}]
        items = inuse.venv_items(targets, [process(702, "/usr/bin/python3")])
        self.assertEqual(items, [])


if __name__ == "__main__":
    unittest.main()

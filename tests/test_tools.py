import os
import shutil
import stat
import sys
import time
import unittest
from unittest import mock

import support
from tools import run_tool


class RunToolTest(support.ProjectTest):
    folder_name = "projet été"

    def python(self, code, **options):
        return run_tool([sys.executable, "-c", code], self.project, **options)

    def plant_program(self, folder, name="survol-test-tool"):
        """Put a working program in a folder: a copy of git, renamed."""
        folder.mkdir(parents=True, exist_ok=True)
        real = shutil.which("git")
        target = folder / (name + (".exe" if os.name == "nt" else ""))
        if os.name == "nt":
            shutil.copy(real, target)
        else:
            target.write_text("#!/bin/sh\necho planted\n", encoding="utf-8")
            target.chmod(target.stat().st_mode | stat.S_IXUSR)
        return name

    def test_returns_exit_code_and_output(self):
        result = self.python("import sys; print('résultat'); sys.exit(3)")
        self.assertEqual((result.status, result.code, result.stdout.strip()), ("ok", 3, "résultat"))

    def test_runs_inside_the_project(self):
        result = self.python("import os; print(os.path.basename(os.getcwd()))")
        self.assertEqual(result.stdout.strip(), "projet été")

    def test_settings_reach_the_tool(self):
        result = self.python("import os; print(os.environ['SURVOL_TEST'])", settings={"SURVOL_TEST": "yes"})
        self.assertEqual(result.stdout.strip(), "yes")

    def test_missing_tool_is_reported_not_raised(self):
        self.assertEqual(run_tool(["no-such-tool-anywhere"], self.project).status, "missing")

    def test_finds_a_tool_on_the_path(self):
        folder = self.outside / "bin"
        name = self.plant_program(folder)
        with mock.patch.dict(os.environ, {"PATH": str(folder)}):
            self.assertEqual(run_tool([name, "--version"], self.project).status, "ok")

    def test_never_runs_a_program_from_the_project(self):
        name = self.plant_program(self.project)
        self.plant_program(self.project / "bin")
        search = os.pathsep.join([".", "", str(self.project), str(self.project / "bin")])
        before = os.getcwd()
        os.chdir(self.project)
        self.addCleanup(os.chdir, before)
        with mock.patch.dict(os.environ, {"PATH": search}):
            self.assertEqual(run_tool([name, "--version"], self.project).status, "missing")

    def test_slow_tool_is_stopped_with_everything_it_started(self):
        code = (
            "import subprocess, sys, time;"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']);"
            "time.sleep(30)"
        )
        started = time.monotonic()
        result = self.python(code, timeout=1)
        self.assertEqual(result.status, "timed_out")
        self.assertLess(time.monotonic() - started, 10)

    def test_git_settings_from_the_project_cannot_start_a_program(self):
        self.write("a.txt", "a")
        self.commit_all()
        marker = self.outside / "ran.txt"
        script = self.outside / "hook.sh"
        script.write_text(f"#!/bin/sh\necho ran > '{marker.as_posix()}'\n", encoding="utf-8", newline="\n")
        script.chmod(0o755)
        self.git("config", "core.fsmonitor", script.as_posix())
        self.assertEqual(run_tool(["git", "status", "--porcelain"], self.project).code, 0)
        self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()

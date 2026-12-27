import os
import shutil
import stat
import sys
import time
import unittest
from unittest import mock

import support
import tools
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
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(2); open(\"alive\", \"w\")']);"
            "time.sleep(30)"
        )
        started = time.monotonic()
        result = self.python(code, timeout=1)
        self.assertEqual(result.status, "timed_out")
        self.assertLess(time.monotonic() - started, 10)
        time.sleep(max(0.0, started + 4 - time.monotonic()))
        self.assertFalse((self.project / "alive").exists())

    def test_answer_that_would_fill_the_memory_is_cut_short(self):
        endless = "import sys\nwhile True: sys.{}.write('x' * 1000 + chr(10))"
        with mock.patch.object(tools, "LONGEST_ANSWER", 50_000):
            self.assertEqual(self.python("print('x' * 40_000)").status, "ok")
            self.assertEqual(self.python("print('x' * 60_000)").status, "too_long")
            for stream in ("stdout", "stderr"):
                started = time.monotonic()
                result = self.python(endless.format(stream), timeout=20)
                self.assertEqual((result.status, result.stdout, result.stderr), ("too_long", "", ""))
                self.assertLess(time.monotonic() - started, 10)
        self.assertIn("more than Survol can read", tools.why_failed("betterleaks", result, (0,)))

    def test_line_ends_and_strange_bytes(self):
        result = self.python("import sys; sys.stdout.buffer.write(b'a\\r\\nb\\xff\\n')")
        self.assertEqual(result.stdout, "a\nb\ufffd\n")

    def test_program_that_leaves_another_one_talking_is_not_waited_for(self):
        code = "import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(9)'])"
        started = time.monotonic()
        self.assertEqual(self.python(code, timeout=1).status, "timed_out")
        self.assertLess(time.monotonic() - started, 8)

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

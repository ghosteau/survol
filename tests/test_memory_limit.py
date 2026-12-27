import os
import subprocess
import sys
import unittest

import support


@unittest.skipUnless(sys.platform in ("win32", "linux"), "no limit on this system")
class MemoryLimitTest(unittest.TestCase):
    def run_python(self, code):
        """In a program of its own, which loads what every test loads."""
        settings = {name: value for name, value in os.environ.items() if name != "SURVOL_REAL_SCANNERS"}
        return subprocess.run([sys.executable, "-c", f"import support\n{code}"], cwd=support.ROOT / "tests",
                              env=settings, capture_output=True, text=True, timeout=60)

    def test_test_that_takes_too_much_is_stopped(self):
        done = self.run_python("bytearray(3 << 30)")  # only asked for, never filled
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("MemoryError", done.stderr)

    def test_normal_amount_is_fine(self):
        self.assertEqual(self.run_python("bytearray(200 << 20)").returncode, 0)


if __name__ == "__main__":
    unittest.main()

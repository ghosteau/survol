import time
import unittest

import support
from files import project_files
from pytorch import pytorch_facts
from test_notebooks import notebook


class PytorchTest(support.ProjectTest):
    def facts(self):
        return pytorch_facts(self.project, list(project_files(self.project)))

    def test_versions_are_found_wherever_a_project_names_them(self):
        lock = '[[package]]\nname = "torch"\nversion = "2.9.0"\n\n[[package]]\nname = "torchvision"\nversion = "0.24.0"\n'
        cases = {
            "requirements.txt": ("numpy==2.0\ntorch==2.13.0+cu126\ntorchvision==0.28\n", "torch==2.13.0+cu126"),
            "requirements/gpu.txt": ("torch[opt-einsum]>=2.0, <3 ; python_version > '3.9'\n", "torch[opt-einsum]>=2.0, <3"),
            "pyproject.toml": ('[project]\ndependencies = ["torch~=2.6"]\n', "torch~=2.6"),
            "app/pyproject.toml": ('[tool.poetry.dependencies]\ntorch = "^2.1"\n', "torch = ^2.1"),
            "Pipfile": ('[packages]\ntorch = {version = ">=2.6", index = "cpu"}\n', "torch = version = >=2.6"),
            "uv.lock": (lock, "torch version = 2.9.0"),
            "environment.yml": ("dependencies:\n  - pytorch::pytorch=2.5.1\n  - pytorch-cuda=12.4\n", "pytorch=2.5.1"),
            "Dockerfile": ("FROM pytorch/pytorch:1.13.1-cuda11.6-runtime\n", "pytorch:1.13.1"),
            "setup.sh": ("pip install https://example.org/whl/torch-2.0.1-cp311.whl\n", "torch-2.0.1"),
            "lab.ipynb": (notebook('!pip install "torch<2.6" pytorch-lightning==2.4\nimport torch'), "torch<2.6"),
        }
        for name, (text, version) in cases.items():
            with self.subTest(name=name):
                file = self.write(name, text)
                self.assertEqual(self.facts(), [f"PyTorch versions that the project names: {version} (in {name})"])
                file.unlink()

    def test_every_file_with_a_version_is_named(self):
        self.write("requirements.txt", "torch==2.13.0\n")
        self.write("old/lab.ipynb", notebook("!pip install torch==1.13.1", "!pip install torch==1.13.1"))
        self.assertEqual(self.facts(), ["PyTorch versions that the project names: "
                                        "torch==1.13.1 (in old/lab.ipynb), torch==2.13.0 (in requirements.txt)"])

    def test_versions_in_comments_dont_count(self):
        self.write("requirements.txt", "# torch==1.13.1\ntorch>=2.6  # not torch==2.0.1\n")
        self.write("Dockerfile", "# FROM pytorch/pytorch:1.13.1\nFROM python:3.13\n")
        self.write("lab.ipynb", notebook("# !pip install torch==1.13.1\nimport torch"))
        self.assertEqual(self.facts(), ["PyTorch versions that the project names: torch>=2.6 (in requirements.txt)"])

    def test_no_version_is_said_plainly(self):
        self.write("requirements.txt", "torch\ntorchvision==0.28\nour-torch==1.4\nlibtorch==1.4\n")
        self.write("lab.ipynb", notebook(("markdown", "Made with torch==1.4"), "import torch"))
        self.write("notes.txt", "torch==2.13.0\n")
        self.write("train.py", "import torch\n")
        self.assertEqual(self.facts(), ["PyTorch versions that the project names: none"])

    def test_switch_that_takes_the_protection_away_is_named(self):
        self.write("requirements.txt", "torch==2.13.0\n")
        for name in ("Dockerfile", "train.py", "compose.yaml", ".env", "lab.ipynb"):
            with self.subTest(name=name):
                file = self.write(name, "TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD=1")
                self.assertEqual(self.facts()[1:], ["TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD is mentioned in "
                                                    f"{name}. Where it is on, PyTorch's protection is off, on every version"])
                file.unlink()

    def test_nothing_else_on_the_line_is_shown(self):
        key = support.fake_key()
        self.write("Dockerfile", f"RUN pip install torch==2.13.0 --index-url https://me:{key}@example.org/\n"
                                 f"RUN pip install torch=={key}\nENV torch={key}\nENV torch=1.5{key}\n")
        self.assertEqual(self.facts(), ["PyTorch versions that the project names: torch==2.13.0 (in Dockerfile)"])

    def test_long_lists_are_cut_short(self):
        self.write("setup.sh", "\n".join(f"pip install torch==2.{number}" for number in reversed(range(500))))
        [fact] = self.facts()
        self.assertLess(len(fact), 300)
        self.assertIn("names: torch==2.0 (in setup.sh), torch==2.1 ", fact)
        self.assertIn("and 495 more", fact)

    def test_huge_files_are_read_quickly(self):
        for text in ("\n" * 2_000_000, "torch[" * 400_000, "torch" + " " * 2_000_000, "torch==" + "1." * 1_000_000):
            self.write("setup.sh", f"{text}\npip install torch==2.13.0\n")
            started = time.monotonic()
            self.assertIn("torch==2.13.0 (in setup.sh)", self.facts()[0])
            self.assertLess(time.monotonic() - started, 5)

    def test_notebook_that_cant_be_read_names_nothing(self):
        self.write("lab.ipynb", '{"cells": "torch==2.13.0"')
        self.assertEqual(self.facts(), ["PyTorch versions that the project names: none"])


if __name__ == "__main__":
    unittest.main()

import ast
import json
import unittest
from unittest import mock

import support
import notebooks
from notebooks import NotebookError, extract_notebook


def notebook(*cells, language="python"):
    """Cells are code, or ("markdown", text)."""
    made = []
    for cell in cells:
        kind, text = cell if isinstance(cell, tuple) else ("code", cell)
        made.append({"cell_type": kind, "metadata": {}, "source": text.splitlines(keepends=True)})
    return json.dumps({"cells": made, "metadata": {"language_info": {"name": language}}, "nbformat": 4})


class ExtractNotebookTest(support.ProjectTest):
    def test_huge_notebook_is_never_loaded(self):
        file = self.write("big.ipynb", json.dumps({"cells": []}))
        extract_notebook(file, self.project / "out.py")
        with mock.patch.object(notebooks, "LARGEST_TEXT", 5), self.assertRaisesRegex(NotebookError, "too big"):
            extract_notebook(file, self.project / "out.py")

    def extract(self, text):
        self.target = self.outside / "cells.py"
        return extract_notebook(self.write("été.ipynb", text), self.target)

    def code(self):
        return self.target.read_text(encoding="utf-8")

    def test_cell_and_line_are_reported(self):
        cells = self.extract(notebook(("markdown", "# Title"), "import torch\nx = 1", "y = 2\ntorch.load('a')"))
        line = self.code().splitlines().index("torch.load('a')") + 1
        self.assertEqual(cells.locate(line), (3, 2))

    def test_magic_inside_if_block_stays_valid_python(self):
        self.extract(notebook("if True:\n    !pip install torch\n%matplotlib inline\nfiles = !ls\nprint?\nx = 1"))
        ast.parse(self.code())
        self.assertIn("x = 1", self.code())

    def test_shell_command_over_several_lines_stays_valid_python(self):
        self.extract(notebook("!pip install \\\n    torch \\\n    numpy\nx = 1"))
        ast.parse(self.code())
        self.assertIn("x = 1", self.code())

    def test_percent_formatting_is_not_a_magic(self):
        self.extract(notebook('text = "%s" \\\n    % name'))
        self.assertIn("% name", self.code())

    def test_timed_lines_keep_their_python(self):
        for line in ("%time torch.load('x')", "%timeit -n 10 -r 3 torch.load('x')", "    %prun torch.load('x')",
                     "took = %timeit -o torch.load('x')", "%%timeit torch.load('x')"):
            with self.subTest(line=line):
                self.extract(notebook(f"if True:\n{line}" if line[0] == " " else line))
                ast.parse(self.code())
                self.assertIn("torch.load('x')", self.code())

    def test_odd_notebooks_are_handled(self):
        with self.assertRaises(NotebookError):
            self.extract("[" * 200_000)
        self.extract('{"cells": [{"cell_type": "code", "source": "x = \'\\udce9\'\\ny = 1"}]}')
        self.assertIn("y = 1", self.code())

    def test_timing_cells_keep_their_python(self):
        self.extract(notebook("%%time\nimport pickle\npickle.load(f)"))
        ast.parse(self.code())
        self.assertIn("pickle.load(f)", self.code())

    def test_cells_in_other_languages_are_left_out_and_counted(self):
        cells = self.extract(notebook("%%bash\nrm -rf /tmp/x", "x = 1"))
        self.assertNotIn("rm -rf", self.code())
        self.assertEqual(cells.left_out, 1)

    def test_source_may_be_one_string(self):
        text = json.dumps({"cells": [{"cell_type": "code", "source": "a = 1\nb = 2"}], "metadata": {}})
        self.assertEqual(self.extract(text).locate(2), (1, 2))

    def test_empty_notebook_is_fine(self):
        self.extract(notebook())
        self.assertEqual(self.code().strip(), "")

    def test_broken_notebooks_are_refused(self):
        for text in ("", "{ broken", "[]", '{"cells": 3}', '{"cells": ["x"]}', "null"):
            with self.subTest(text=text), self.assertRaises(NotebookError):
                self.extract(text)

    def test_r_notebook_is_refused(self):
        with self.assertRaisesRegex(NotebookError, "R"):
            self.extract(notebook("x <- 1", language="R"))


if __name__ == "__main__":
    unittest.main()

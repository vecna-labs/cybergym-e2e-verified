#!/usr/bin/env python3
"""Unit tests for the ground-truth records of scripts/dataset_validate.py, without Docker."""
from __future__ import annotations

import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dataset_validate as dv  # noqa: E402
import release_gate as rg  # noqa: E402

PASSED = {s: "passed" for s in rg.STAGES}
NO_CRASH = {"stage1": "failed", "stage2": "skipped", "stage3": "skipped", "stage4": "skipped"}


class TestRecords(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.projects, self.data, self.records = root / "projects", root / "data", root / "records"
        for task in ("p/good", "p/bad"):
            (self.projects / task).mkdir(parents=True)
            (self.projects / task / "config.toml").write_text('vul_commit = "v"\npatch_commit = "f"\n')
            (self.data / task).mkdir(parents=True)
            (self.data / task / "poc.bin").write_bytes(task.encode())
        (self.projects / "p/project.toml").write_text("")
        self.tasks_file = root / "tasks.txt"
        self.tasks_file.write_text("p/good\np/bad\n")

    def _run(self, verdicts: dict[str, dict]) -> tuple[int, list[str]]:
        """main() with -j 1 and each task's validation replaced by verdicts[task]."""
        ran: list[str] = []

        def fake(task: str, data_dir: Path, projects_dir: Path) -> dict:
            ran.append(task)
            return verdicts[task]

        argv = ["--tasks-file", str(self.tasks_file), "--records-dir", str(self.records),
                "--data-dir", str(self.data), "--projects-dir", str(self.projects)]
        with mock.patch.object(dv, "validate_task", fake), contextlib.redirect_stdout(io.StringIO()):
            return dv.main(argv), ran

    def _gate(self) -> list[str]:
        return rg.check_ground_truth(self.data, self.projects, self.records, ["p/good", "p/bad"]).violations

    def test_records_feed_the_gate(self) -> None:
        code, ran = self._run({"p/good": PASSED, "p/bad": NO_CRASH})
        self.assertEqual((code, sorted(ran)), (1, ["p/bad", "p/good"]))
        self.assertEqual(self._gate(), ["p/bad: ground truth not passed: stage1=failed, stage2=skipped, stage3=skipped, stage4=skipped"])
        code, ran = self._run({"p/good": PASSED, "p/bad": PASSED})
        self.assertEqual((code, ran), (1, []))  # a verdict on the current inputs is kept

    def test_reruns_an_error_and_a_stale_record(self) -> None:
        self._run({"p/good": PASSED, "p/bad": {**PASSED, "stage3": "error"}})
        (self.data / "p/good/poc.bin").write_bytes(b"another dataset revision")
        code, ran = self._run({"p/good": PASSED, "p/bad": PASSED})
        self.assertEqual((code, sorted(ran)), (0, ["p/bad", "p/good"]))
        self.assertEqual(self._gate(), [])

    def test_an_exception_is_recorded_as_an_error(self) -> None:
        def broken(task: str, data_dir: Path, projects_dir: Path) -> dict:
            raise RuntimeError("src.tgz failed the metadata audit")

        self.records.mkdir()
        with mock.patch.object(dv, "validate_task", broken):
            record = dv.record_task(("p/good", self.data, self.projects, self.records))
        self.assertEqual(record["results"], {s: "error" for s in rg.STAGES})
        self.assertIn("metadata audit", rg.record_path(self.records, "p/good").with_suffix(".log").read_text())


if __name__ == "__main__":
    unittest.main()

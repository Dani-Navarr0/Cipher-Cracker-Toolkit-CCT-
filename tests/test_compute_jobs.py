"""compute.run_jobs, the parallel runner of tools 27 and 55-57.
Run: python -m unittest tests.test_compute_jobs"""
import contextlib
import io
import os
import sys
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts"), os.path.join(ROOT, "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

import compute  # noqa: E402


def process_of(job):
    return os.getpid()


def slow_square(job):
    time.sleep(0.05 * (5 - job))                 # the later jobs finish first
    return job * job


def refuse(job):
    raise ValueError(f"job {job}")


class RunJobsTests(unittest.TestCase):
    def test_results_are_in_job_order(self):
        counts = []
        with mock.patch.object(compute, "workers", lambda jobs=None: 3):
            found = compute.run_jobs(slow_square, [1, 2, 3, 4], lambda results: counts.append(len(results)))
        self.assertEqual((found, counts), ([1, 4, 9, 16], [1, 2, 3, 4]))
        self.assertEqual(compute.run_jobs(abs, []), [])

    def test_ctrl_c_keeps_the_finished_runs_and_starts_no_others(self):
        def stop(results):
            if len(results) == 2:
                raise KeyboardInterrupt
        with contextlib.redirect_stdout(io.StringIO()) as printed, \
                mock.patch.object(compute, "workers", lambda jobs=None: 1):
            self.assertEqual(compute.run_jobs(abs, [-1, -2, -3, -4], stop), [1, 2])
        self.assertIn("Interrupted", printed.getvalue())

    def test_one_worker_is_a_process_too(self):
        """In this process the engine's wrapper would swallow Ctrl+C, run after run."""
        with mock.patch.object(compute, "workers", lambda jobs=None: 1):
            self.assertNotIn(os.getpid(), compute.run_jobs(process_of, [1, 2]))

    def test_an_error_in_a_job_is_raised(self):
        with self.assertRaisesRegex(ValueError, "job 1"):
            compute.run_jobs(refuse, [1])


if __name__ == "__main__":
    unittest.main()

"""Replicate-level resume: a finished replicate is skipped, an interrupted one can be cleared and rerun."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from pipeline.db import (  # noqa: E402
    campaign_run_status,
    clear_campaign_run,
    complete_campaign_run,
    init_db,
    log_campaign_run,
)


class CampaignResumeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "campaign.db")
        init_db(self.db)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_unknown_replicate_has_no_status(self):
        self.assertIsNone(campaign_run_status(self.db, "guided-pt-r1"))

    def test_started_replicate_is_incomplete_until_completed(self):
        log_campaign_run(self.db, "guided-pt-r1", "guided", 1, "base.bin", 100, 5,
                         fitness_mode="novel_bypass")
        self.assertEqual(campaign_run_status(self.db, "guided-pt-r1"), "incomplete")
        complete_campaign_run(self.db, "guided-pt-r1")
        self.assertEqual(campaign_run_status(self.db, "guided-pt-r1"), "completed")

    def test_clear_removes_only_the_named_replicate(self):
        log_campaign_run(self.db, "guided-pt-r1", "guided", 1, "base.bin", 100, 5)
        log_campaign_run(self.db, "unguided-pt-r1", "unguided", 1, "base.bin", 100, 5)
        removed = clear_campaign_run(self.db, "guided-pt-r1")
        self.assertEqual(removed, 0)
        self.assertIsNone(campaign_run_status(self.db, "guided-pt-r1"))
        self.assertEqual(campaign_run_status(self.db, "unguided-pt-r1"), "incomplete")


if __name__ == "__main__":
    unittest.main()

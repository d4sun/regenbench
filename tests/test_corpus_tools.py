"""Hermetic tests for the corpus tooling: crawl shard filter, orphan adoption,
manifest verification and flat-view linking, and the README figure generators.

No network access and no model files are needed: every test builds its own
small corpus in a temporary directory.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock
from xml.dom import minidom

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import scripts.crawl_benign as crawl  # noqa: E402
import scripts.link_corpus_views as views  # noqa: E402
import scripts.render_readme_figures as figs  # noqa: E402


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class CrawlShardFilterTests(unittest.TestCase):
    def test_split_shards_are_excluded(self):
        self.assertIsNotNone(crawl.SHARD_RE.search("Model-Q8_0-00001-of-00003.gguf"))
        self.assertIsNotNone(crawl.SHARD_RE.search("GLM-5.2-UD-IQ1_M-00006-of-00006.gguf"))

    def test_single_file_gguf_is_kept(self):
        self.assertIsNone(crawl.SHARD_RE.search("Qwen3-0.6B-Q4_K_M.gguf"))
        self.assertIsNone(crawl.SHARD_RE.search("tinyllama-1.1b-chat.Q4_K_M.gguf"))


class AdoptOrphansTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.out = os.path.join(self.tmp, "crawled")
        os.makedirs(self.out)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, rel: str, data: bytes) -> str:
        path = os.path.join(self.out, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def test_adopts_unlisted_top_level_model_with_repo_id_and_format(self):
        self._write("text-generation/acme_tiny-llm/pytorch_model.bin", b"pt-bytes")
        self._write("question-answering/acme_qa-gguf/model.gguf", b"gguf-bytes")
        adopted = crawl.adopt_orphans(self.out, known=set(), listed_locals=set())
        by_repo = {a["repo_id"]: a for a in adopted}
        self.assertEqual(set(by_repo), {"acme/tiny-llm", "acme/qa-gguf"})
        pt = by_repo["acme/tiny-llm"]
        self.assertEqual((pt["cluster"], pt["format"]), ("text-generation", "pt"))
        self.assertEqual(pt["sha256"], _sha(b"pt-bytes"))
        self.assertEqual(pt["local_path"],
                         os.path.join("crawled", "text-generation", "acme_tiny-llm", "pytorch_model.bin"))
        self.assertEqual((pt["likes"], pt["downloads"]), (0, 0))
        self.assertEqual(by_repo["acme/qa-gguf"]["format"], "gguf")

    def test_skips_files_already_listed_in_manifest(self):
        path = self._write("text-generation/acme_listed/pytorch_model.bin", b"listed")
        rel = os.path.relpath(path, start=os.path.dirname(self.out))
        adopted = crawl.adopt_orphans(self.out, known=set(), listed_locals={rel})
        self.assertEqual(adopted, [])

    def test_skips_content_already_recorded_by_hash(self):
        self._write("text-generation/acme_dup/pytorch_model.bin", b"same")
        adopted = crawl.adopt_orphans(self.out, known={_sha(b"same")}, listed_locals=set())
        self.assertEqual(adopted, [])

    def test_ignores_non_model_files(self):
        self._write("text-generation/acme_readme/README.md", b"doc")
        self._write("text-generation/acme_cfg/config.json", b"{}")
        self.assertEqual(crawl.adopt_orphans(self.out, known=set(), listed_locals=set()), [])


class VerifyAndLinkViewsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.crawled = os.path.join(self.tmp, "crawled")
        self.out = os.path.join(self.tmp, "views")
        os.makedirs(self.crawled)
        self.manifest = os.path.join(self.tmp, "seed_manifest.json")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _model(self, rel: str, data: bytes, cluster: str, repo: str, fmt: str) -> dict:
        path = os.path.join(self.crawled, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        return {"local_path": os.path.join("crawled", rel), "sha256": _sha(data),
                "cluster": cluster, "repo_id": repo, "format": fmt}

    def _write_manifest(self, models):
        with open(self.manifest, "w") as f:
            json.dump({"models": models}, f)

    def _run(self):
        argv = ["link_corpus_views.py", "--manifest", self.manifest,
                "--corpus-root", self.crawled, "--out", self.out]
        with mock.patch.object(sys, "argv", argv):
            return views.main()

    def test_links_every_verified_entry_into_format_views(self):
        m1 = self._model("text-generation/acme_a/pytorch_model.bin", b"a", "text-generation", "acme/a", "pt")
        m2 = self._model("token-classification/acme_b/b.gguf", b"b", "token-classification", "acme/b", "gguf")
        self._write_manifest([m1, m2])
        self.assertEqual(self._run(), 0)
        self.assertTrue(os.path.exists(os.path.join(
            self.out, "all_pt", "text-generation__acme_a.bin")))
        self.assertTrue(os.path.exists(os.path.join(
            self.out, "all_gguf", "token-classification__acme_b.gguf")))

    def test_missing_file_links_nothing_and_fails(self):
        ok = self._model("text-generation/acme_ok/pytorch_model.bin", b"ok", "text-generation", "acme/ok", "pt")
        gone = self._model("text-generation/acme_gone/pytorch_model.bin", b"gone",
                           "text-generation", "acme/gone", "pt")
        os.remove(os.path.join(self.crawled, "text-generation", "acme_gone", "pytorch_model.bin"))
        self._write_manifest([ok, gone])
        self.assertEqual(self._run(), 1)
        self.assertFalse(os.path.exists(self.out))

    def test_hash_mismatch_links_nothing_and_fails(self):
        m = self._model("text-generation/acme_c/pytorch_model.bin", b"real", "text-generation", "acme/c", "pt")
        m["sha256"] = _sha(b"something else")
        self._write_manifest([m])
        self.assertEqual(self._run(), 1)
        self.assertFalse(os.path.exists(self.out))


class FigureGeneratorTests(unittest.TestCase):
    """Every figure must be well-formed XML; data-driven ones read a temp corpus."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.tmp, "data", "crawled"))
        os.makedirs(os.path.join(self.tmp, "real_benign_corpus"))
        models = [
            {"cluster": "text-generation", "format": "pt"},
            {"cluster": "text-generation", "format": "gguf"},
            {"cluster": "question-answering", "format": "pt"},
        ]
        with open(os.path.join(self.tmp, "data", "crawled", "seed_manifest.json"), "w") as f:
            json.dump({"models": models}, f)
        report = {"summary": {"n": 200, "verdict_benign": 188, "verdict_malicious": 7,
                              "verdict_error": 5, "positive_rate": 0.94}}
        with open(os.path.join(self.tmp, "real_benign_corpus", "oracle-validation.json"), "w") as f:
            json.dump(report, f)
        self._patch = mock.patch.object(figs, "ROOT", self.tmp)
        self._patch.start()

    def tearDown(self):
        self._patch.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_all_figures_are_well_formed_svg(self):
        for name, fn in {
            "architecture": figs.architecture, "results": figs.results,
            "bypass-share": figs.bypass_share, "gguf-detection": figs.gguf,
            "corpus-distribution": figs.corpus_distribution,
            "pipeline-steps": figs.pipeline_steps, "oracle-validation": figs.oracle_validation,
        }.items():
            with self.subTest(figure=name):
                doc = minidom.parseString(fn())
                self.assertEqual(doc.documentElement.tagName, "svg")

    def test_corpus_distribution_reports_manifest_totals(self):
        svg = figs.corpus_distribution()
        self.assertIn("Corpus: 3 real models", svg)
        self.assertIn("Totals: PT 2, GGUF 1", svg)

    def test_oracle_validation_reports_verdict_counts(self):
        svg = figs.oracle_validation()
        self.assertIn("200 sampled benign models", svg)
        self.assertIn("188 of 200", svg)
        self.assertIn("7 of 200", svg)


if __name__ == "__main__":
    unittest.main()

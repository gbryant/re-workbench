import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import triage


class ModelTests(unittest.TestCase):
    def test_missing_lms(self):
        with patch.object(triage, "run", side_effect=FileNotFoundError):
            rows, warning = triage.lms_models()
        self.assertEqual(rows, [])
        self.assertIn("lms", warning)

    def test_specific_backend(self):
        row = dict(backend="ollama", name="tiny")
        with patch.object(triage, "lms_models") as other, \
             patch.object(triage, "ollama_models", return_value=([row], None)):
            self.assertEqual(triage.resolve_models(["ollama:tiny"]), [row])
            other.assert_not_called()

    def test_unload_only_owned_instance(self):
        be = triage.Backend(dict(backend="lms", name="tiny"), 4096)
        with patch.object(triage, "http_json"), patch.object(triage, "run") as run:
            run.return_value.returncode = 0
            be.load()
            be.unload()
            be.unload()
            self.assertEqual(run.call_count, 2)
            run.assert_called_with([triage.LMS, "unload", be.ident], check=True)

    def test_preloaded_ollama(self):
        be = triage.Backend(dict(backend="ollama", name="tiny", loaded=True), 4096)
        with patch.object(triage, "ensure_ollama"), patch.object(triage, "http_json") as http:
            be.load()
            be.unload()
            self.assertEqual(http.call_count, 1)


class SummaryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.wd = Path(tmp.name)
        tree = self.wd / "tree"
        (tree / "fn").mkdir(parents=True)
        (tree / "meta.json").write_text("{}")
        (tree / "INDEX.tsv").write_text("header\n0x1\t10\tmain\t0\t0\t2\t-\t-\n")
        (tree / "fn/0x1.c").write_text("int main() {\nreturn 123456;\n}")
        self.funcs = triage.load_functions(self.wd)
        self.path = self.wd / "summaries/lms_tiny.jsonl"
        self.path.parent.mkdir()

    def test_limit_and_retry(self):
        self.assertNotIn("code", self.funcs[0])
        be = Mock()
        be.chat.side_effect = [TimeoutError("timeout"), dict(
            text="PURPOSE: return a constant", secs=1, in_tok=10, out_tok=5, empty_with_reasoning=False)]
        for _ in range(3):
            records = triage.run_summaries(be, self.funcs, self.path, 14)
        self.assertEqual(len(records), 1)
        self.assertTrue(records[0]["parsed"])
        self.assertEqual(be.chat.call_count, 2)
        prompt = be.chat.call_args.args[1]
        self.assertIn("truncated", prompt)
        self.assertNotIn("123456", prompt)

    def test_cached_summary_skips_load(self):
        self.path.write_text(json.dumps(dict(addr="0x1", parsed=True)) + "\n")
        args = Mock(cmd="summarize", min_chars=1, max_chars=100, max_functions=1, select="size")
        with patch.object(triage, "model_arg", return_value=dict(backend="lms", name="tiny")), \
             patch.object(triage.Backend, "load") as load:
            triage.cmd_summarize(args, self.wd)
            load.assert_not_called()

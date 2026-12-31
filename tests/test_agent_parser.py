#!/usr/bin/env python3
"""Unit tests for the ask-agent reply parser (triage.parse_agent_reply).

Covers the tool-call dialects local coder models emit - in particular the
qwen3-coder-next `ACTION: run_python` + ```python fenced-code``` form, where the
code is a markdown fence instead of {"code": "..."} JSON. Run:

    .venv/bin/python tests/test_agent_parser.py
"""
import sys
from pathlib import Path

import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import triage

P = triage.parse_agent_reply


class AgentParserTests(unittest.TestCase):
    def test_reply_dialects(self):
        def check(name, cond):
            with self.subTest(name=name):
                self.assertTrue(cond)

        # --- the coder dialect this fix targets: ACTION: run_python + ```python fence ---
        quinn = ('Let me load the binary.\n\nACTION: run_python\n'
                 '```python\nimport triage_emu as emu\ne = emu.load()\nprint(e.image_base)\n```')
        r = P(quinn)
        check("quinn fence -> run_python action", r[0] == "action" and r[1] == "run_python")
        check("quinn fence -> code captured", r[0] == "action" and "import triage_emu" in r[2].get("code", ""))

        r = P("ACTION: run_python\n```\nprint(1+1)\n```")
        check("fence without language label", r[0] == "action" and r[2].get("code") == "print(1+1)")

        r = P("ACTION: run_python\n```python\nx=1\nprint(x)")          # no closing fence (truncated)
        check("truncated fence recovered", r[0] == "action" and r[2].get("code", "").startswith("x=1"))

        # --- regressions: existing dialects must still parse ---
        r = P('ACTION: run_python {"code": "print(42)"}')
        check("json args dialect", r[0] == "action" and r[2].get("code") == "print(42)")

        r = P('ACTION: {"tool":"read_fn","addr":"0x140001000"}')
        check("tool-object dialect", r[0] == "action" and r[1] == "read_fn" and r[2].get("addr") == "0x140001000")

        r = P('ACTION: list_fns {"limit": 50}')
        check("bare-name + json", r[0] == "action" and r[1] == "list_fns" and r[2].get("limit") == 50)

        # --- safety: fence shortcut must not over-trigger ---
        r = P("I'll use run_python next. Plan:\n```text\nfoo\n```\n\nFINAL: all done")
        check("prose + FINAL -> final (not a call)", r[0] == "final")

        r = P("ACTION: read_fn\n```\n0x140001000\n```")
        check("non-run_python + fence -> none (needs JSON)", r[0] == "none")

        r = P("FINAL: the answer is 42")
        check("plain FINAL", r[0] == "final" and "42" in r[1])

        # --- multi-call parser (coder models batch several tool calls per reply) ---
        MP = triage.parse_agent_replies
        batched = ('intro\n<tool_call>\nACTION: {"tool":"grep_strings","args":{"regex":"TLS"}}\n'
                   '<tool_call>\nACTION: {"tool":"read_fn","args":{"addr":"0x1400"}}\n'
                   '<tool_call>\nACTION: {"tool":"callsite","args":{"addr":"0x14030af60"}}')
        r = MP(batched)
        check("batched -> actions list", r[0] == "actions" and len(r[1]) == 3)
        check("batched preserves order", r[0] == "actions" and [t for t, _ in r[1]] == ["grep_strings", "read_fn", "callsite"])
        check("single action -> actions[1]", MP('ACTION: list_fns {"limit": 5}')[0] == "actions")
        check("single run_python fence -> actions", MP("ACTION: run_python\n```\nprint(1)\n```")[0] == "actions")
        check("multi: FINAL only -> final", MP("FINAL: done")[0] == "final")
        check("multi: prose -> none", MP("no calls here")[0] == "none")
        check("max_calls cap", len(MP("\n".join('ACTION: {"tool":"disasm","args":{"addr":"0x%d"}}' % i
                                                for i in range(20)))[1]) <= 10)

        # --- `final` terminator tool (native callers end by calling a tool, so they need one) ---
        check("final in full schema", "final" in [s["function"]["name"] for s in triage.tool_schemas()])
        check("final offered even in readonly", "final" in [s["function"]["name"]
              for s in triage.tool_schemas(allow={"read_fn"})])
        check("is_final: FINAL", triage._is_final_tool("FINAL"))
        check("is_final: final_answer", triage._is_final_tool("final_answer"))
        check("is_final: submit_answer", triage._is_final_tool("submit_answer"))
        check("is_final: not a real tool", not triage._is_final_tool("read_fn"))
        check("is_final: non-string safe", not triage._is_final_tool(None))
        # answer in ad-hoc keys (the qwen3 regression: FINAL {sha256:..., comp_size:...}) is preserved
        fa = triage._final_answer_from_tool({"sha256": "abc", "comp_size": 123}, "")
        check("final answer keeps ad-hoc fields", "abc" in fa and "comp_size" in fa)
        # a named answer field + prose both survive
        fa = triage._final_answer_from_tool({"answer": "done"}, "prose here")
        check("final answer: prose + answer field", "prose here" in fa and "done" in fa)
        # AGENT_TOOLS all have native schemas (the assert that guards invisibility)
        check("every AGENT_TOOL has a schema", set(triage.AGENT_TOOLS) <= set(triage._TOOL_SPECS))


if __name__ == "__main__":
    unittest.main()

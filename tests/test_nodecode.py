"""Unit tests for Nodecode Sublime Text 4 plugin helpers and HTTP/SSE client."""

import io
import json
import os
import threading
import unittest
from unittest import mock
from urllib import error as urllib_error

from nodecode_lib.client import (
    NodecodeClient,
    NodecodeError,
    RequestCancelledError,
    check_preflight_cost_cap,
    compute_cyber_v1_cost_usd,
    format_usage_summary,
    parse_retry_after,
    resolve_api_key,
)
from nodecode_lib.guards import (
    build_prompt_cache_key,
    extract_code_replacement,
    is_blocked_path,
    redact_secrets,
    truncate_content,
    validate_base_url,
)
from nodecode_lib.prompts import (
    build_ask_messages,
    build_edit_messages,
    build_explain_messages,
    build_security_audit_messages,
)


class _FakeHTTPResponse:
    def __init__(self, body_bytes: bytes) -> None:
        self._buf = io.BytesIO(body_bytes)

    def read(self, amt: int = -1) -> bytes:
        return self._buf.read(amt)

    def readline(self) -> bytes:
        return self._buf.readline()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self._buf.close()
        return False


class TestGuards(unittest.TestCase):
    def test_validate_base_url(self) -> None:
        self.assertEqual(
            validate_base_url("https://api.nodecode.ai/v1/"),
            "https://api.nodecode.ai/v1",
        )
        self.assertEqual(
            validate_base_url("http://127.0.0.1:8000/v1"),
            "http://127.0.0.1:8000/v1",
        )
        self.assertEqual(
            validate_base_url("http://localhost:11434/v1"),
            "http://localhost:11434/v1",
        )
        with self.assertRaises(ValueError):
            validate_base_url("http://example.com/v1")
        with self.assertRaises(ValueError):
            validate_base_url("ftp://api.nodecode.ai/v1")
        with self.assertRaises(ValueError):
            validate_base_url("")

    def test_is_blocked_path(self) -> None:
        self.assertEqual(is_blocked_path("/project/.env"), ".env")
        self.assertEqual(is_blocked_path("C:\\repo\\.env.production"), ".env.*")
        self.assertEqual(is_blocked_path("/keys/server.pem"), "*.pem")
        self.assertEqual(is_blocked_path("/home/user/.ssh/id_ed25519"), "*id_ed25519*")
        self.assertEqual(is_blocked_path("/app/prod_secret.json"), "*secret*")
        self.assertIsNone(is_blocked_path("/app/src/auth.py"))
        self.assertIsNone(is_blocked_path(None))

    def test_truncate_content(self) -> None:
        text, trunc = truncate_content("abcdef", 10)
        self.assertEqual(text, "abcdef")
        self.assertFalse(trunc)

        text2, trunc2 = truncate_content("abcdefghij", 4)
        self.assertTrue(trunc2)
        self.assertTrue(text2.startswith("abcd"))
        self.assertIn("truncated 6 characters", text2)

    def test_redact_secrets(self) -> None:
        raw = "Authorization: Bearer nc_live_secretvalue123456 failed with sk-abcdef1234567890"
        cleaned = redact_secrets(raw, extra_secrets=("custom-token-9999",))
        self.assertNotIn("nc_live_secretvalue123456", cleaned)
        self.assertNotIn("sk-abcdef1234567890", cleaned)
        self.assertIn("[REDACTED]", cleaned)

        raw2 = "leak custom-token-9999 here"
        self.assertEqual(redact_secrets(raw2, ("custom-token-9999",)), "leak [REDACTED] here")

    def test_prompt_cache_key_opaque(self) -> None:
        k1 = build_prompt_cache_key("sublime", "/home/alice/secret-repo", "nodecode-cyber-v1")
        k2 = build_prompt_cache_key("sublime", "/home/alice/secret-repo", "nodecode-cyber-v1")
        k3 = build_prompt_cache_key("sublime", "/home/alice/other-repo", "nodecode-cyber-v1")
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, k3)
        self.assertNotIn("alice", k1)
        self.assertNotIn("secret-repo", k1)
        self.assertTrue(k1.startswith("sublime-"))

    def test_extract_code_replacement(self) -> None:
        raw = "<think>checking edge cases</think>\n```python\ndef add(a, b):\n    return a + b\n```"
        self.assertEqual(extract_code_replacement(raw), "def add(a, b):\n    return a + b")
        self.assertEqual(extract_code_replacement("x = 1"), "x = 1")


class TestPricingAndPrompts(unittest.TestCase):
    def test_cyber_v1_tiered_cost(self) -> None:
        # 1M uncached input ($0.33) + 0 cached + 1M output ($1.32) = $1.65
        self.assertAlmostEqual(compute_cyber_v1_cost_usd(1_000_000, 0, 1_000_000), 1.65, places=6)
        # Under 262,144 threshold: 100k cached ($0.009/M) + 0 uncached + 0 output = $0.0009
        self.assertAlmostEqual(compute_cyber_v1_cost_usd(100_000, 100_000, 0), 0.0009, places=6)
        # Over 262,144 threshold: 4x cached rate ($0.036/M) on 300k cached = $0.0108
        self.assertAlmostEqual(compute_cyber_v1_cost_usd(300_000, 300_000, 0), 0.0108, places=6)

    def test_preflight_cost_cap(self) -> None:
        msgs = build_security_audit_messages("x = 1\n" * 5000, "app.py", "Python")
        with self.assertRaises(NodecodeError):
            check_preflight_cost_cap(msgs, max_tokens=4096, max_cost_usd=0.0001, model="nodecode-cyber-v1")
        # High cap passes
        check_preflight_cost_cap(msgs, max_tokens=512, max_cost_usd=1.0, model="nodecode-cyber-v1")

    def test_format_usage_summary(self) -> None:
        summary = format_usage_summary(
            {
                "prompt_tokens": 1000,
                "completion_tokens": 200,
                "prompt_tokens_details": {"cached_tokens": 800},
            },
            "nodecode-cyber-v1",
        )
        self.assertIn("in=1000", summary)
        self.assertIn("out=200", summary)
        self.assertIn("cached=800 (80%)", summary)
        self.assertIn("est=$", summary)

    def test_prompt_builders(self) -> None:
        self.assertEqual(len(build_ask_messages("Why?", "a = 1", "a.py", "Python")), 2)
        self.assertEqual(len(build_explain_messages("a = 1", "a.py", "Python")), 2)
        self.assertEqual(len(build_edit_messages("Add types", "def f(x): return x", "a.py", "Python")), 2)
        audit = build_security_audit_messages("eval(x)", "a.py", "Python")
        self.assertIn("eval(x)", audit[1]["content"])

    def test_resolve_api_key(self) -> None:
        self.assertEqual(resolve_api_key("nc_direct", "NODECODE_TEST_ENV"), "nc_direct")
        with mock.patch.dict(os.environ, {"NODECODE_TEST_ENV": "nc_from_env"}):
            self.assertEqual(resolve_api_key("", "NODECODE_TEST_ENV"), "nc_from_env")

    def test_parse_retry_after(self) -> None:
        self.assertEqual(parse_retry_after("2.5"), 2.5)
        self.assertEqual(parse_retry_after("999", max_wait=15.0), 15.0)
        self.assertIsNone(parse_retry_after("not-a-number"))


class TestClient(unittest.TestCase):
    def test_streaming_sse_with_reasoning_and_usage(self) -> None:
        sse = (
            'data: {"choices":[{"delta":{"reasoning":"Step 1. "}}]}\n\n'
            'data: {"choices":[{"delta":{"content":"Hello "}}]}\n\n'
            'data: {"choices":[{"delta":{"content":"world"}}]}\n\n'
            'data: {"choices":[],"usage":{"prompt_tokens":50,"completion_tokens":10,"prompt_tokens_details":{"cached_tokens":40}}}\n\n'
            'data: [DONE]\n\n'
        ).encode("utf-8")

        client = NodecodeClient(api_key="nc_test_key_123456", base_url="https://api.nodecode.ai/v1")
        got_c = []
        got_r = []
        with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(sse)):
            content, reasoning, usage = client.chat_completion(
                messages=[{"role": "user", "content": "hi"}],
                stream=True,
                on_content=got_c.append,
                on_reasoning=got_r.append,
                prompt_cache_key="sublime-1234",
            )
        self.assertEqual(content, "Hello world")
        self.assertEqual(reasoning, "Step 1. ")
        self.assertEqual(got_c, ["Hello ", "world"])
        self.assertEqual(got_r, ["Step 1. "])
        self.assertEqual(usage["prompt_tokens"], 50)

    def test_blocking_response(self) -> None:
        payload = json.dumps(
            {
                "choices": [{"message": {"content": "ok", "reasoning": "thought"}}],
                "usage": {"prompt_tokens": 12, "completion_tokens": 2},
            }
        ).encode("utf-8")
        client = NodecodeClient(api_key="nc_test_key_123456", base_url="https://api.nodecode.ai/v1")
        with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(payload)):
            content, reasoning, usage = client.chat_completion(
                messages=[{"role": "user", "content": "ping"}],
                stream=False,
            )
        self.assertEqual(content, "ok")
        self.assertEqual(reasoning, "thought")
        self.assertEqual(usage["completion_tokens"], 2)

    def test_retry_after_and_error_redaction(self) -> None:
        err_429 = urllib_error.HTTPError(
            url="https://api.nodecode.ai/v1/chat/completions",
            code=429,
            msg="Too Many Requests",
            hdrs={"Retry-After": "0"},
            fp=io.BytesIO(b'{"error":{"message":"rate limit for nc_supersecret999999"}}'),
        )
        ok_resp = _FakeHTTPResponse(
            json.dumps({"choices": [{"message": {"content": "recovered"}}]}).encode("utf-8")
        )
        client = NodecodeClient(api_key="nc_supersecret999999", max_retries=1)
        with mock.patch("urllib.request.urlopen", side_effect=[err_429, ok_resp]):
            content, _, _ = client.chat_completion(
                messages=[{"role": "user", "content": "hi"}],
                stream=False,
            )
        self.assertEqual(content, "recovered")

        err_401 = urllib_error.HTTPError(
            url="https://api.nodecode.ai/v1/models",
            code=401,
            msg="Unauthorized",
            hdrs={},
            fp=io.BytesIO(b'{"error":{"message":"invalid key nc_supersecret999999"}}'),
        )
        with mock.patch("urllib.request.urlopen", side_effect=err_401):
            with self.assertRaises(NodecodeError) as ctx:
                client.list_models()
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertNotIn("nc_supersecret999999", str(ctx.exception))
        self.assertIn("[REDACTED]", str(ctx.exception))

    def test_cancellation(self) -> None:
        client = NodecodeClient(api_key="nc_test_key_123456")
        ev = threading.Event()
        ev.set()
        with self.assertRaises(RequestCancelledError):
            client.list_models(cancel_event=ev)


if __name__ == "__main__":
    unittest.main()

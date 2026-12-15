"""Tests for model context resolution and token-to-character conversion."""

import os
import unittest
from unittest.mock import patch

from oasis import config
from oasis.config import _embedding_max_chunk_chars_env_name, _parse_env_model_ctx
from oasis.helpers.model_context import (
    coerce_positive_int,
    embedding_chunk_chars,
    resolve_declared_context_tokens,
)


class TestCoercePositiveInt(unittest.TestCase):
    def test_accepts_ints_and_floats(self):
        self.assertEqual(coerce_positive_int(8192), 8192)
        self.assertEqual(coerce_positive_int(8192.0), 8192)
        self.assertEqual(coerce_positive_int("520064"), 520064)

    def test_rejects_invalid_values(self):
        for value in (
            None,
            True,
            False,
            0,
            -1,
            "abc",
            "",
            "inf",
            "-inf",
            "nan",
            "1e999",
            float("nan"),
            float("inf"),
        ):
            self.assertIsNone(coerce_positive_int(value))


class TestEmbeddingChunkChars(unittest.TestCase):
    def test_bge_m3_default_cap(self):
        with patch.object(config, "EMBEDDING_MAX_CHUNK_CHARS", 4096):
            self.assertEqual(embedding_chunk_chars(8192), 4096)

    def test_full_context_opt_in(self):
        with patch.object(config, "EMBEDDING_MAX_CHUNK_CHARS", 32768):
            # 8192 tokens * 0.9 usage * 3.5 chars/token
            self.assertEqual(embedding_chunk_chars(8192), 25804)

    def test_custom_conversion_and_cap(self):
        with patch.object(config, "EMBEDDING_MAX_CHUNK_CHARS", 10000):
            self.assertEqual(
                embedding_chunk_chars(1000, chars_per_token=4.0, usage=1.0), 4000
            )
            self.assertEqual(
                embedding_chunk_chars(1000, chars_per_token=4.0, usage=1.0, max_chars=3000),
                3000,
            )

    def test_floor_applies_to_tiny_contexts(self):
        with patch.object(config, "EMBEDDING_DETECTED_CHUNK_SIZE_MIN", 64):
            self.assertEqual(embedding_chunk_chars(1), 64)

    def test_unknown_context_falls_back_to_default_chunk(self):
        with patch.object(config, "MAX_CHUNK_SIZE", 2048):
            self.assertEqual(embedding_chunk_chars(None), 2048)


class TestDeclaredContextTokens(unittest.TestCase):
    def test_exact_and_case_insensitive_lookup(self):
        with patch.object(config, "MODEL_CTX_TOKENS", {"bge-m3": 8192}):
            self.assertEqual(resolve_declared_context_tokens("bge-m3"), 8192)
            self.assertEqual(resolve_declared_context_tokens("BGE-M3"), 8192)
            self.assertIsNone(resolve_declared_context_tokens("qwen4"))

    def test_invalid_declared_value_is_ignored(self):
        with patch.object(config, "MODEL_CTX_TOKENS", {"bge-m3": "not-a-number"}):
            self.assertIsNone(resolve_declared_context_tokens("bge-m3"))


class TestParseEnvModelCtx(unittest.TestCase):
    def test_parses_model_tokens_csv(self):
        with patch.dict(
            os.environ,
            {"OASIS_MODEL_CTX_TOKENS": "bge-m3=8192, qwen4-35b-a3b=520064"},
        ):
            self.assertEqual(
                _parse_env_model_ctx("OASIS_MODEL_CTX_TOKENS"),
                {"bge-m3": 8192, "qwen4-35b-a3b": 520064},
            )

    def test_ignores_invalid_entries(self):
        with patch.dict(
            os.environ,
            {"OASIS_MODEL_CTX_TOKENS": "ok=1024,bad,zero=0,neg=-1,text=abc"},
        ):
            self.assertEqual(
                _parse_env_model_ctx("OASIS_MODEL_CTX_TOKENS"), {"ok": 1024}
            )


class TestEmbeddingMaxChunkEnvAlias(unittest.TestCase):
    def test_new_env_wins_when_both_are_set(self):
        with patch.dict(
            os.environ,
            {
                "OASIS_EMBEDDING_MAX_CHUNK_CHARS": "2048",
                "OASIS_EMBEDDING_DETECTED_CHUNK_SIZE_MAX": "8192",
            },
            clear=True,
        ):
            self.assertEqual(
                _embedding_max_chunk_chars_env_name(),
                "OASIS_EMBEDDING_MAX_CHUNK_CHARS",
            )

    def test_legacy_env_is_used_when_new_is_unset(self):
        with patch.dict(
            os.environ,
            {"OASIS_EMBEDDING_DETECTED_CHUNK_SIZE_MAX": "8192"},
            clear=True,
        ):
            self.assertEqual(
                _embedding_max_chunk_chars_env_name(),
                "OASIS_EMBEDDING_DETECTED_CHUNK_SIZE_MAX",
            )

    def test_new_env_is_default_when_neither_is_set(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(
                _embedding_max_chunk_chars_env_name(),
                "OASIS_EMBEDDING_MAX_CHUNK_CHARS",
            )


if __name__ == "__main__":
    unittest.main()

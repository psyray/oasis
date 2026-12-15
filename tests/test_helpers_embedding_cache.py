"""Tests for embedding cache naming, resolution, and manager integration."""

import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from typing import cast
from unittest.mock import patch

from oasis.embedding import EmbeddingManager
from oasis.helpers.assistant.web.rag import embedding_cache_file_path
from oasis.helpers.embedding import (
    embedding_cache_filename,
    embedding_cache_globs,
    resolve_embedding_cache_file,
)


class TestEmbeddingCacheNaming(unittest.TestCase):
    def test_filename_includes_chunk_size(self):
        self.assertEqual(
            embedding_cache_filename("abc123", "bge-m3", 4096),
            "abc123_bge_m3.c4096.cache",
        )

    def test_unknown_chunk_size_uses_auto_tag(self):
        self.assertEqual(
            embedding_cache_filename("abc123", "bge-m3", "auto-detected"),
            "abc123_bge_m3.cauto.cache",
        )

    def test_globs_cover_legacy_and_chunked_files(self):
        self.assertEqual(
            embedding_cache_globs("abc123", "bge-m3"),
            ("abc123_bge_m3.cache", "abc123_bge_m3.c*.cache"),
        )


class TestResolveEmbeddingCacheFile(unittest.TestCase):
    def test_prefers_newest_cache_across_legacy_and_chunked(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            legacy = cache_dir / "abc_bge_m3.cache"
            old = cache_dir / "abc_bge_m3.c4096.cache"
            new = cache_dir / "abc_bge_m3.c8192.cache"
            for path in (legacy, old, new):
                path.write_text("x")
            os.utime(legacy, (500, 500))
            os.utime(old, (1000, 1000))
            os.utime(new, (2000, 2000))
            self.assertEqual(
                resolve_embedding_cache_file(cache_dir, "abc", "bge-m3"), new
            )

    def test_newer_legacy_cache_wins_over_older_chunked(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            legacy = cache_dir / "abc_bge_m3.cache"
            chunked = cache_dir / "abc_bge_m3.c4096.cache"
            for path in (legacy, chunked):
                path.write_text("x")
            os.utime(chunked, (1000, 1000))
            os.utime(legacy, (2000, 2000))
            self.assertEqual(
                resolve_embedding_cache_file(cache_dir, "abc", "bge-m3"), legacy
            )

    def test_falls_back_to_legacy_when_no_chunked_cache_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            legacy = cache_dir / "abc_bge_m3.cache"
            legacy.write_text("x")
            self.assertEqual(
                resolve_embedding_cache_file(cache_dir, "abc", "bge-m3"), legacy
            )

    def test_does_not_match_a_longer_model_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            other = cache_dir / "abc_bge_m3_extra.c4096.cache"
            other.write_text("x")
            self.assertEqual(
                resolve_embedding_cache_file(cache_dir, "abc", "bge-m3"),
                cache_dir / "abc_bge_m3.cache",
            )


class TestEmbeddingManagerCacheIntegration(unittest.TestCase):
    @staticmethod
    def _manager(base_dir: Path, chunk_size: int = 4096) -> EmbeddingManager:
        manager = object.__new__(EmbeddingManager)
        manager.input_path = base_dir / "project"
        manager.project_name = None
        manager.embedding_model = "bge-m3"
        manager.chunk_size = chunk_size
        manager.clear_cache = False
        manager.cache_days = 7
        manager.code_base = {}
        return manager

    def test_setup_cache_writes_chunk_tagged_filename(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp)
            manager = self._manager(base_dir)
            with patch("oasis.embedding.create_cache_dir", return_value=base_dir):
                manager._setup_cache()
            cache_file = cast(Path, manager.cache_file)
            self.assertTrue(cache_file.name.endswith(".c4096.cache"))

    def test_clear_removes_only_requested_model_variants(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            target_legacy = cache_dir / "abc_bge_m3.cache"
            target_chunk = cache_dir / "abc_bge_m3.c4096.cache"
            other_chunk = cache_dir / "abc_bge_m3_extra.c4096.cache"
            for path in (target_legacy, target_chunk, other_chunk):
                path.write_text("x")

            manager = self._manager(cache_dir)
            manager._cache_path_id = "abc"
            manager.cache_file = target_chunk
            manager.clear_embeddings_cache()

            self.assertFalse(target_legacy.exists())
            self.assertFalse(target_chunk.exists())
            self.assertTrue(other_chunk.exists())


class TestAssistantRagCachePath(unittest.TestCase):
    def test_assistant_resolves_chunked_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp)
            project_dir = base_dir / "project"
            project_dir.mkdir()
            cache_dir = base_dir / "cache"
            cache_dir.mkdir()
            path_id = hashlib.sha1(
                str(project_dir.resolve()).encode("utf-8")
            ).hexdigest()[:16]
            chunked = cache_dir / f"{path_id}_bge_m3.c4096.cache"
            chunked.write_text("x")

            with patch(
                "oasis.helpers.assistant.web.rag.create_cache_dir",
                return_value=cache_dir,
            ):
                resolved = embedding_cache_file_path(project_dir, "bge-m3")

            self.assertEqual(resolved, chunked)


if __name__ == "__main__":
    unittest.main()

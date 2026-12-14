"""Tests for embedding cache naming (chunk-size aware)."""

import unittest

from oasis.helpers.embedding import embedding_cache_filename, embedding_cache_globs


class TestEmbeddingCacheNaming(unittest.TestCase):
    def test_filename_includes_chunk_size(self):
        self.assertEqual(
            embedding_cache_filename("abc123", "bge-m3", 8192),
            "abc123_bge_m3_c8192.cache",
        )

    def test_unknown_chunk_size_uses_auto_tag(self):
        self.assertEqual(
            embedding_cache_filename("abc123", "bge-m3", "auto-detected"),
            "abc123_bge_m3_cauto.cache",
        )

    def test_globs_cover_legacy_and_chunked_files(self):
        self.assertEqual(
            embedding_cache_globs("abc123", "bge-m3"),
            ("abc123_bge_m3.cache", "abc123_bge_m3_c*.cache"),
        )


if __name__ == "__main__":
    unittest.main()

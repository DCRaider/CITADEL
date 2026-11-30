"""HTTPS role credentials must come from bounded private regular files."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
from email.message import Message
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from counterchain.https_server import (
    CounterChainHandler, _read_token, _validate_tls_path,
)


class TokenFileTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.token = self.root / "llm.token"
        self.token.write_text("T" * 48 + "\n", encoding="utf-8")
        self.token.chmod(0o600)

    def test_private_regular_token_is_accepted(self) -> None:
        self.assertEqual(_read_token(self.token), "T" * 48)

    def test_writable_parent_and_broad_file_mode_are_rejected(self) -> None:
        self.root.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "directory.*private"):
            _read_token(self.token)
        self.root.chmod(0o700)
        self.token.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "file.*private"):
            _read_token(self.token)

    def test_token_and_parent_symlinks_are_rejected(self) -> None:
        target = self.root / "other.token"
        target.write_text("A" * 48, encoding="utf-8")
        target.chmod(0o600)
        self.token.unlink()
        self.token.symlink_to(target)
        with self.assertRaises(ValueError):
            _read_token(self.token)
        alias = self.root.parent / (self.root.name + "-alias")
        alias.symlink_to(self.root, target_is_directory=True)
        self.addCleanup(alias.unlink)
        with self.assertRaises(ValueError):
            _read_token(alias / "other.token")

    def test_final_path_swap_to_symlink_is_rejected(self) -> None:
        replacement = self.root / "replacement.token"
        replacement.write_text("A" * 48, encoding="utf-8")
        replacement.chmod(0o600)
        original_open = os.open
        opens = 0

        def swap_at_open(*args: object, **kwargs: object) -> int:
            nonlocal opens
            opens += 1
            if opens == 2:
                self.token.unlink()
                self.token.symlink_to(replacement)
            return original_open(*args, **kwargs)

        with patch("counterchain.https_server.os.open", side_effect=swap_at_open):
            with self.assertRaises(ValueError):
                _read_token(self.token)

    def test_oversized_token_and_fifo_are_rejected(self) -> None:
        self.token.write_text("T" * 1025, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "size limit"):
            _read_token(self.token)
        self.token.unlink()
        os.mkfifo(self.token, 0o600)
        with self.assertRaisesRegex(ValueError, "regular"):
            _read_token(self.token)

    def test_non_ascii_token_and_header_are_rejected_cleanly(self) -> None:
        self.token.write_text("é" * 48, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "ASCII"):
            _read_token(self.token)
        handler = object.__new__(CounterChainHandler)
        handler.server = SimpleNamespace(tokens={"llm": "A" * 48})
        handler.headers = Message()
        handler.headers["Authorization"] = "Bearer é"
        self.assertIsNone(handler._role())

    def test_tls_key_requires_private_directory_and_regular_file(self) -> None:
        key = self.root / "key.pem"
        key.write_text("synthetic-test-key", encoding="ascii")
        key.chmod(0o600)
        _validate_tls_path(key, private_key=True)
        self.root.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "directory.*private"):
            _validate_tls_path(key, private_key=True)
        self.root.chmod(0o700)
        key.unlink()
        key.symlink_to(self.token)
        with self.assertRaises(ValueError):
            _validate_tls_path(key, private_key=True)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Unit tests for the published-site content checker."""

from __future__ import annotations

import importlib.util
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github" / "scripts" / "check_public_content.py"


def load_checker():
    spec = importlib.util.spec_from_file_location("check_public_content", SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


checker = load_checker()


def messages(text: str) -> list[str]:
    return [message for _line, message in checker.scan(text)]


class PublishedFilesTests(unittest.TestCase):
    def test_projects_html_and_nested_text_are_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.html").write_text("<html></html>", encoding="utf-8")
            (root / "404.html").write_text("<html></html>", encoding="utf-8")
            (root / "favicon.svg").write_text("<svg></svg>", encoding="utf-8")
            page = root / "projects" / "example.html"
            nested = root / "projects" / "notes" / "extra.txt"
            skipped = root / "projects" / "ignore.md"
            page.parent.mkdir(parents=True)
            nested.parent.mkdir(parents=True)
            page.write_text("<html><body>ok</body></html>", encoding="utf-8")
            nested.write_text("ok", encoding="utf-8")
            skipped.write_text("not scanned", encoding="utf-8")

            files = checker.published_files(root)
            self.assertIn(page, files)
            self.assertIn(nested, files)
            self.assertNotIn(skipped, files)

    def test_projects_html_secret_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.html").write_text("<html></html>", encoding="utf-8")
            (root / "404.html").write_text("<html></html>", encoding="utf-8")
            (root / "favicon.svg").write_text("<svg></svg>", encoding="utf-8")
            page = root / "projects" / "leak.html"
            page.parent.mkdir()
            token = "ghp_" + ("a" * 36)
            page.write_text(f"<p>{token}</p>", encoding="utf-8")

            problems = checker.check_root(root)
            self.assertTrue(any("projects/leak.html" in item and "GitHub token" in item for item in problems))


class ScanDetectionTests(unittest.TestCase):
    def test_secret_email_private_ip_and_private_host(self) -> None:
        aws_key = "AKIA" + ("A" * 16)
        text = "\n".join(
            [
                f"key {aws_key}",
                "contact analyst@example.com",
                "resolver 10.0.0.8",
                "see https://files.internal/report",
            ]
        )
        found = messages(text)
        self.assertIn("AWS access key id", found)
        self.assertIn("email address", found)
        self.assertIn("private IP address", found)
        self.assertIn("private hostname files.internal", found)

    def test_allowlisted_host_is_accepted(self) -> None:
        text = "Reference https://attack.mitre.org/techniques/T1059/ and https://csrc.nist.gov/"
        found = messages(text)
        self.assertFalse(any(item.startswith("unexpected host") for item in found))

    def test_unexpected_host_is_reported(self) -> None:
        found = messages("See https://unexpected.example/writeup")
        self.assertIn("unexpected host unexpected.example", found)

    def test_undefanged_public_ip_and_hash_are_reported(self) -> None:
        digest = "a" * 64
        found = messages(f"indicator 8.8.8.8 hash {digest}")
        self.assertIn("undefanged IP address", found)
        self.assertIn("undefanged hash", found)

    def test_defanged_ip_is_not_reported(self) -> None:
        found = messages("indicator 8.8.8[.]8")
        self.assertNotIn("undefanged IP address", found)
        self.assertNotIn("private IP address", found)

    def test_github_commit_blob_and_tree_urls_pass(self) -> None:
        sha = "a" * 40
        urls = (
            f"https://github.com/0xctnc/example/commit/{sha}",
            f"https://github.com/0xctnc/example/blob/{sha}/rule.yml",
            f"https://github.com/0xctnc/example/tree/{sha}",
            f"https://github.com/0xctnc/example/raw/{sha}/rule.yml",
        )
        for url in urls:
            found = messages(f"See {url}")
            self.assertNotIn("undefanged hash", found, url)
            self.assertFalse(any(item.startswith("unexpected host") for item in found), url)

    def test_hash_in_non_commit_allowlisted_url_is_reported(self) -> None:
        sha1 = "b" * 40
        sha256 = "c" * 64
        cases = (
            f"https://github.com/0xctnc/example/releases/download/{sha256}/ioc.txt",
            f"https://github.com/0xctnc/example/releases/download/ioc?sha1={sha1}",
            f"https://attack.mitre.org/techniques/T1059/#{sha256}",
            f"https://csrc.nist.gov/pubs/{sha1}",
        )
        for url in cases:
            found = messages(f"See {url}")
            self.assertIn("undefanged hash", found, url)

    def test_forbidden_vendor_terms_are_reported(self) -> None:
        found = messages("Do not publish XQL, Cortex, or XSIAM.")
        self.assertIn("forbidden term XQL", found)
        self.assertIn("forbidden term Cortex", found)
        self.assertIn("forbidden term XSIAM", found)

    def test_legitimate_detection_language_is_clean(self) -> None:
        text = (
            "Sigma rules and KQL detections mapped to ATT&CK. "
            "See https://sigmahq.io/ and https://owasp.org/."
        )
        self.assertEqual(messages(text), [])


class CurrentSiteTests(unittest.TestCase):
    def test_current_published_site_passes(self) -> None:
        self.assertEqual(checker.check_root(ROOT), [])
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            status = checker.main()
        self.assertEqual(status, 0)
        self.assertIn("public-content: ok", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()

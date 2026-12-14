import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "extractor"))
import extract_arch  # noqa: E402


class ExtractorTests(unittest.TestCase):
    def test_python_ts_secret_redaction_and_yaml(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "ci@bokralabs.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "BokraLabs CI"], cwd=root, check=True)

            (root / ".arch.yml").write_text(
                'slug: demo-app\ntitle: "Demo System"\nliveUrl: https://demo.egouda.xyz\ncategory: Public Web\nstack:\n  - Python\n  - React\n',
                encoding="utf-8",
            )
            (root / ".env").write_text("SECRET=supersecretvalue123\n", encoding="utf-8")
            (root / "app.py").write_text(
                'def handle():\n    tok = "ghp_1234567890abcdefghij"\n    if path == "/api/health":\n        return 200\n# CREATE TABLE IF NOT EXISTS items (id INTEGER)\n',
                encoding="utf-8",
            )
            (root / "web").mkdir()
            (root / "web" / "App.tsx").write_text(
                'export function DashboardView() { return null; }\n',
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "feat: initial demo commit"], cwd=root, check=True)

            cfg = extract_arch.parse_simple_yaml((root / ".arch.yml").read_text())
            self.assertEqual(cfg["slug"], "demo-app")
            self.assertEqual(cfg["stack"], ["Python", "React"])

            meta = extract_arch.git_meta(root)
            payload = extract_arch.build_projection(root, "demo-app", cfg, meta)
            self.assertEqual(payload["title"], "Demo System")
            self.assertEqual(payload["liveUrl"], "https://demo.egouda.xyz")
            self.assertEqual(payload["commitMessage"], "feat: initial demo commit")

            paths = [f["path"] for f in payload["codeFiles"]]
            self.assertNotIn(".env", paths)
            self.assertIn("app.py", paths)
            self.assertIn("web/App.tsx", paths)

            app_entry = next(f for f in payload["codeFiles"] if f["path"] == "app.py")
            self.assertNotIn("ghp_1234567890abcdefghij", app_entry.get("excerpt", ""))
            self.assertIn("[REDACTED_GH_TOKEN]", app_entry.get("excerpt", ""))
            self.assertIn("/api/health", app_entry.get("routes", []))
            self.assertIn("items", app_entry.get("tables", []))

    def test_dry_run_and_publish_mock(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "ci@bokralabs.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "BokraLabs CI"], cwd=root, check=True)
            (root / "main.py").write_text("def hello():\n    return 'world'\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)

            published_calls = []

            def fake_publish(arch_url, token, slug, payload):
                published_calls.append((arch_url, token, slug, len(payload["nodes"])))
                return {"revisionId": 1, "totalRevisions": 1}

            with patch.object(extract_arch, "publish_payload", side_effect=fake_publish):
                res = extract_arch.run_for_target(
                    root, "mini-svc", {}, "", 1, "https://arch.egouda.xyz", "tok123", True, None
                )
            self.assertEqual(res, ["mini-svc"])
            self.assertEqual(len(published_calls), 1)
            self.assertEqual(published_calls[0][2], "mini-svc")

    def test_history_multi_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "ci@bokralabs.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "BokraLabs CI"], cwd=root, check=True)
            (root / "app.py").write_text("def v1():\n    return 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "v1 commit"], cwd=root, check=True)
            (root / "app.py").write_text("def v1():\n    return 1\n\ndef v2():\n    return 2\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "v2 commit"], cwd=root, check=True)

            published_calls = []

            def fake_publish(arch_url, token, slug, payload):
                published_calls.append((payload["commitMessage"], len(payload["codeFiles"])))
                return {"revisionId": len(published_calls), "totalRevisions": len(published_calls)}

            with patch.object(extract_arch, "publish_payload", side_effect=fake_publish):
                res = extract_arch.run_for_target(
                    root, "hist-svc", {}, "", 2, "https://arch.egouda.xyz", "tok123", True, None
                )
            self.assertEqual(len(res), 2)
            self.assertEqual([c[0] for c in published_calls], ["v1 commit", "v2 commit"])


if __name__ == "__main__":
    unittest.main()

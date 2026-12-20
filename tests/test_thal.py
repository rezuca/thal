import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent
THAL_PY = REPO_DIR / "thal.py"
sys.path.insert(0, str(REPO_DIR))

import thal  # noqa: E402


class TestThalUnit(unittest.TestCase):
    def test_clean_url_strips_tracking_and_trailing_punct(self):
        cleaned, host = thal.clean_url("https://github.com/rezuca/kerykon?utm_source=ig&fbclid=xyz.")
        self.assertEqual(cleaned, "https://github.com/rezuca/kerykon")
        self.assertEqual(host, "github.com")

        wiki, _ = thal.clean_url("https://en.wikipedia.org/wiki/Thalamus_(brain)).")
        self.assertEqual(wiki, "https://en.wikipedia.org/wiki/Thalamus_(brain)")

    def test_otp_extraction_ignores_year(self):
        item = thal.route_payload("Your 2026 bank login OTP is 849201. Valid 5 mins.")
        self.assertEqual(item.kind, "otp")
        self.assertEqual(item.entities.get("otp_code"), "849201")
        self.assertEqual(item.ttl, thal.OTP_DEFAULT_TTL_SECONDS)

    def test_due_time_guards_invalid_hours(self):
        self.assertIsNone(thal.parse_due_time("remind me at 15pm"))
        self.assertIsNone(thal.parse_due_time("remind me at 0am"))
        self.assertIsNone(thal.parse_due_time("remind me in 0 mins"))
        self.assertIsNotNone(thal.parse_due_time("remind me tomorrow at 5:30 PM"))

    def test_expense_parsing(self):
        self.assertIsNone(thal.parse_expense("Paid Rs. 0 to test"))
        debit = thal.parse_expense("UPI Rs. 450 paid to Chai Corner txn 99281")
        self.assertEqual(debit["amount"], 450.0)
        self.assertEqual(debit["currency"], "INR")
        self.assertEqual(debit["direction"], "debit")
        self.assertEqual(debit["category"], "food")

        credit = thal.parse_expense("Received ₹2,500 from Acme Studio via UPI")
        self.assertEqual(credit["amount"], 2500.0)
        self.assertEqual(credit["direction"], "credit")
        self.assertEqual(credit["merchant"], "Acme Studio")


class TestThalCLI(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.db = self.root / "thal.kdb"
        self.rules = self.root / "rules.json"
        self.env = {
            **os.environ,
            "PYTHONPATH": str(REPO_DIR),
            "THAL_PASSPHRASE": "test-passphrase-123",
        }

    def tearDown(self):
        self.td.cleanup()

    def run_cli(self, *args, check=True):
        return subprocess.run(
            [sys.executable, str(THAL_PY), "--db", str(self.db), "--rules", str(self.rules), *args],
            env=self.env,
            capture_output=True,
            text=True,
            check=check,
        )

    def test_end_to_end_workflow(self):
        self.run_cli("rules", "init")
        self.assertTrue(self.rules.exists())

        # Share link with tracking params + rule trigger
        yt = json.loads(self.run_cli("share", "--json", "https://youtube.com/watch?v=abc123&si=track").stdout)
        self.assertEqual(yt["kind"], "link")
        self.assertIn("watch-later", yt["tags"])
        self.assertNotIn("si=", yt["clean_url"])

        # Share finance entries & query SQL spend ledger
        self.run_cli("share", "UPI Rs. 450 paid to Chai Corner txn 99281")
        self.run_cli("share", "Debited ₹1,299 at Flipkart for shoes")
        self.run_cli("share", "Credited INR 5000 from Client")
        spend = json.loads(self.run_cli("spend", "--days", "7", "--json").stdout)
        self.assertEqual(spend["totals"]["INR"]["debit"], 1749.0)
        self.assertEqual(spend["totals"]["INR"]["credit"], 5000.0)

        # Clipboard capture -> task -> due -> done
        task = json.loads(
            self.run_cli("clip", "--text", "Remind me to practice volleyball tomorrow at 5:30 PM", "--json").stdout
        )
        self.assertEqual(task["kind"], "task")
        self.assertIsNotNone(task["due_at"])
        self.run_cli("done", task["id"])
        self.assertEqual(json.loads(self.run_cli("due", "--json").stdout), [])

        # Missing task ID returns non-zero
        self.assertEqual(self.run_cli("done", "thal:missing", check=False).returncode, 1)

        # Whitespace-only input rejected cleanly
        self.assertEqual(self.run_cli("share", "   ", check=False).returncode, 2)

        # Export offline zero-CDN HTML UI
        ui_path = self.root / "vault.html"
        self.run_cli("ui", "--export", str(ui_path))
        html_txt = ui_path.read_text(encoding="utf-8")
        self.assertIn("Chai Corner", html_txt)
        self.assertIn('execCommand("copy")', html_txt)

        # Verify KeryDB integrity & backup
        self.assertIn("OK", self.run_cli("verify").stdout)
        bak = self.root / "backup.kdb"
        self.run_cli("backup", str(bak))
        self.assertTrue(bak.exists() and bak.stat().st_size > 0)

    def test_malformed_user_regex_does_not_crash_share(self):
        self.rules.write_text(
            json.dumps([
                {"name": "bad", "match": {"contains": "[unclosed"}, "actions": {"add_tags": ["nope"]}},
                {"name": "ok", "match": {"kind": "note"}, "actions": {"add_tags": ["safe"]}},
            ]),
            encoding="utf-8",
        )
        doc = json.loads(self.run_cli("share", "--json", "Plain note survives").stdout)
        self.assertIn("safe", doc["tags"])
        self.assertNotIn("nope", doc["tags"])


if __name__ == "__main__":
    unittest.main()

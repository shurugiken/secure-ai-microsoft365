import ast
import importlib.util
import io
import json
import os
from contextlib import redirect_stdout
from pathlib import Path
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import quote


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "examples" / "email_triage_assistant.py"


class EmailTriageTests(unittest.TestCase):
    def test_mailbox_scoping_instructions_remove_entra_grant(self):
        doc = (ROOT / "docs" / "security.md").read_text(encoding="utf-8")
        script = (ROOT / "examples" / "Register-LeastPrivilegeApp.ps1").read_text(encoding="utf-8")
        for source in (doc, script):
            with self.subTest(source="security.md" if source is doc else "PowerShell example"):
                for command in (
                    "New-ServicePrincipal", "New-ManagementScope",
                    "New-ManagementRoleAssignment", "-CustomResourceScope",
                    "Get-MgServicePrincipalAppRoleAssignment",
                    "Remove-MgServicePrincipalAppRoleAssignment",
                    "Test-ServicePrincipalAuthorization",
                ):
                    self.assertTrue(command in source, f"Missing {command}")
                self.assertIn("ignores Entra grants", source)
                self.assertIn("tenant-wide Entra grant", source)
                self.assertNotIn("New-ServicePrincipalRoleAssignment", source)
                self.assertIn("New-ServicePrincipal -AppId $appId -ObjectId $appSpId -ErrorAction Stop", source)
                self.assertIn("-RecipientRestrictionFilter { Alias -eq 'notifications' } -ErrorAction Stop", source)
                self.assertIn("-CustomResourceScope 'MailReaderScope' -ErrorAction Stop", source)

    def test_security_guide_describes_recommendations(self):
        doc = (ROOT / "docs" / "security.md").read_text(encoding="utf-8")
        self.assertNotIn("How this repo addresses it", doc)

    def test_env_example_matches_script(self):
        names = {
            node.args[0].value
            for node in ast.walk(ast.parse(SCRIPT.read_text(encoding="utf-8")))
            if isinstance(node, ast.Call) and ast.unparse(node.func) == "os.environ.get"
        }
        sample = {
            line.split("=", 1)[0]
            for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
            if line and not line.startswith("#")
        }
        self.assertEqual(sample, names)

    def _load_example(self):
        env = {
            "AZURE_TENANT_ID": "test-tenant-not-real",
            "AZURE_CLIENT_ID": "test-client-not-real",
            "AZURE_CLIENT_SECRET": "test-client-secret-not-real",
            "MAILBOX_UPN": "test@example.com",
            "ANTHROPIC_API_KEY": "test-api-key-not-real",
        }
        stubs = {name: ModuleType(name) for name in ("anthropic", "httpx", "msal")}
        stubs["anthropic"].Anthropic = lambda **_: object()
        spec = importlib.util.spec_from_file_location("triage_example_for_test", SCRIPT)
        triage = importlib.util.module_from_spec(spec)
        stubs[spec.name] = triage
        with patch.dict("sys.modules", stubs), patch.dict(os.environ, env, clear=True):
            spec.loader.exec_module(triage)
        return triage

    def test_main_logs_only_message_number_and_exception_class(self):
        triage = self._load_example()
        subject = 'caf\u00e9 "private subject" \\ ' + "x" * 1024
        secret = 'test-exception-secret-not-real-"\\\u00e9'
        escaped = json.dumps(secret)[1:-1]
        variants = (secret, quote(secret, safe=""), escaped, json.dumps(escaped)[1:-1])
        messages = [{"subject": subject}, {"subject": "private failure subject"}]
        result = triage.TriageResult(
            message_id="test-message", subject=subject, sender="test@example.com", received="",
            category="FYI", urgency="Low", summary="", reasoning="", suggested_reply="",
        )
        output = io.StringIO()
        with (
            patch.object(triage, "build_msal_app"),
            patch.object(triage, "acquire_token"),
            patch.object(triage, "list_recent_messages", return_value=messages),
            patch.object(triage, "triage_message", side_effect=[result, ValueError(" ".join(variants))]),
            self.assertLogs("email_triage", level="INFO") as logs,
            redirect_stdout(output),
        ):
            triage.main()

        rendered = "\n".join(logs.output)
        for hidden in (subject, messages[1]["subject"], *variants):
            self.assertNotIn(hidden, rendered)
        self.assertIn("Triaging message 1", rendered)
        self.assertIn("Failed to triage message 2: ValueError", rendered)
        self.assertIn(subject, output.getvalue())

    def _client(self, *blocks):
        client = Mock()
        client.messages.create.return_value = SimpleNamespace(content=list(blocks))
        return client

    def _text(self, text):
        return SimpleNamespace(type="text", text=text)

    def test_triage_reads_text_after_thinking(self):
        triage = self._load_example()
        client = self._client(
            SimpleNamespace(type="thinking", thinking="Draft analysis."),
            self._text(
                "CATEGORY: Action Required\nURGENCY: High\n"
                'SUMMARY: Check the "caf\u00e9" order.\nSUGGESTED_REPLY: I will check.'
            ),
        )

        result = triage.triage_message(client, {"subject": "Order question"})

        self.assertEqual(result.category, "Action Required")
        self.assertEqual(result.urgency, "High")
        self.assertEqual(result.summary, 'Check the "caf\u00e9" order.')
        self.assertEqual(result.suggested_reply, "I will check.")

    def test_triage_reads_one_text_block(self):
        triage = self._load_example()
        client = self._client(self._text(
            "CATEGORY: Action Required\nURGENCY: High\n"
            'SUMMARY: Check the "caf\u00e9" order.\nSUGGESTED_REPLY: I will check.'
        ))

        result = triage.triage_message(client, {"subject": "Order question"})

        self.assertEqual(result.category, "Action Required")
        self.assertEqual(result.urgency, "High")
        self.assertEqual(result.summary, 'Check the "caf\u00e9" order.')
        self.assertEqual(result.suggested_reply, "I will check.")

    def test_triage_reads_fields_from_multiple_text_blocks(self):
        triage = self._load_example()
        client = self._client(self._text("CATEGORY: FYI"), self._text("URGENCY: Medium"))

        result = triage.triage_message(client, {})

        self.assertEqual((result.category, result.urgency), ("FYI", "Medium"))

    def test_triage_sends_model_and_token_budget(self):
        triage = self._load_example()
        client = self._client(self._text("CATEGORY: Other\nURGENCY: Low"))

        triage.triage_message(client, {})

        request = client.messages.create.call_args.kwargs
        self.assertEqual(request["model"], "claude-sonnet-5-5")
        self.assertEqual(request["max_tokens"], 4096)
        self.assertTrue({"thinking", "output_config", "temperature", "tool_choice"}.isdisjoint(request))

    def test_triage_flags_unreadable_replies(self):
        triage = self._load_example()
        replies = {
            "thinking only": [SimpleNamespace(type="thinking", thinking="Draft analysis.")],
            "unknown fields": [self._text("STATUS: I cannot classify this message.")],
            "empty reply": [],
        }
        for name, blocks in replies.items():
            with self.subTest(reply=name):
                result = triage.triage_message(self._client(*blocks), {})
                self.assertEqual((result.category, result.urgency), ("Needs review", "Needs review"))

    def test_triage_flags_missing_or_empty_fields_independently(self):
        triage = self._load_example()
        for reply, expected in (
            ("CATEGORY: \nURGENCY: Low", ("Needs review", "Low")),
            ("CATEGORY: FYI\nURGENCY: \t", ("FYI", "Needs review")),
            ("CATEGORY:\nUnable to classify this message.\nURGENCY: Low", ("Needs review", "Low")),
            ("CATEGORY: FYI\nURGENCY:\nUnable to assign urgency.", ("FYI", "Needs review")),
            ("URGENCY: Low", ("Needs review", "Low")),
            ("CATEGORY: FYI", ("FYI", "Needs review")),
        ):
            with self.subTest(reply=reply):
                result = triage.triage_message(self._client(self._text(reply)), {})
                self.assertEqual((result.category, result.urgency), expected)

    def test_report_puts_unknown_urgency_before_high(self):
        triage = self._load_example()
        results = [
            triage.triage_message(
                self._client(self._text(f"CATEGORY: FYI\nURGENCY: {urgency}")),
                {"subject": subject},
            )
            for urgency, subject in (
                ("High", "High priority email"),
                ("Needs review", "Unclassified email"),
                ("Unclear", "Unknown urgency email"),
            )
        ]

        output = io.StringIO()
        with redirect_stdout(output):
            triage.print_triage_report(results)

        report = output.getvalue()
        self.assertIn("[Needs review]  Unclassified email", report)
        high_position = report.index("[HIGH]  High priority email")
        self.assertLess(report.index("Unclassified email"), high_position)
        self.assertLess(report.index("Unknown urgency email"), high_position)

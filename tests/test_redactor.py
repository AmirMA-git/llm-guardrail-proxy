import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from guardrail.redactor import sanitize_prompt  # noqa: E402


class TestGuardrailRedactor(unittest.TestCase):
    def test_redacts_secrets_and_pii(self) -> None:
        sample = (
            "Contact admin@example.com from 10.10.4.22 using key "
            "sk-proj-1234567890abcdefghij123456 and AKIAIOSFODNN7EXAMPLE."
        )
        res = sanitize_prompt(sample)
        self.assertFalse(res.blocked)
        self.assertIn("[REDACTED_EMAIL]", res.sanitized_text)
        self.assertIn("[REDACTED_INTERNAL_IP]", res.sanitized_text)
        self.assertIn("[REDACTED_API_KEY]", res.sanitized_text)
        self.assertIn("[REDACTED_AWS_KEY]", res.sanitized_text)

    def test_blocks_private_key_material(self) -> None:
        res = sanitize_prompt("-----BEGIN RSA PRIVATE KEY-----\nMIIE...")
        self.assertTrue(res.blocked)
        self.assertIn("PRIVATE_KEY_MATERIAL", res.block_reason)


if __name__ == "__main__":
    unittest.main()

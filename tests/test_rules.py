import unittest

from detector.rules import rule_length, rule_shell, rule_signature

NORMAL = {"content_type": "multipart/form-data; boundary=----abc123"}
ATTACK = {"content_type": "%{(#type='multipart/form-data')" + "x" * 200 + "}"}


class RuleTests(unittest.TestCase):
    def test_normal_request_has_no_alert(self):
        self.assertIsNone(rule_signature(NORMAL))
        self.assertIsNone(rule_length(NORMAL))

    def test_attack_is_detected(self):
        self.assertEqual(rule_signature(ATTACK), "HIGH")
        self.assertEqual(rule_length(ATTACK), "MEDIUM")

    def test_length_limit(self):
        self.assertIsNone(rule_length({"content_type": "a" * 100}))
        self.assertEqual(rule_length({"content_type": "a" * 101}), "MEDIUM")

    def test_java_starting_bash_is_critical(self):
        self.assertEqual(rule_shell({"name": "bash", "initiator": "java"}), "CRITICAL")

    def test_user_shell_is_normal(self):
        self.assertIsNone(rule_shell({"name": "bash", "initiator": "sshd"}))


if __name__ == "__main__":
    unittest.main()
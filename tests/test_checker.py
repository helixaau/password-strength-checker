import unittest

from password_checker.checker import (
    charset_size,
    check_password,
    entropy_bits,
    has_repeats,
    has_sequence,
    human_time,
)


class TestBuildingBlocks(unittest.TestCase):
    def test_charset_size(self):
        self.assertEqual(charset_size("abc"), 26)
        self.assertEqual(charset_size("aB"), 52)
        self.assertEqual(charset_size("aB3"), 62)
        self.assertEqual(charset_size("aB3!"), 94)

    def test_entropy_grows_with_length(self):
        self.assertLess(entropy_bits("abcd"), entropy_bits("abcdefgh"))
        self.assertEqual(entropy_bits(""), 0.0)

    def test_sequences_and_repeats(self):
        self.assertTrue(has_sequence("xx1234yy"))
        self.assertTrue(has_sequence("QWERtyui"))
        self.assertTrue(has_sequence("dcba"))
        self.assertFalse(has_sequence("t9#kQ"))
        self.assertTrue(has_repeats("paaass"))
        self.assertFalse(has_repeats("paass"))

    def test_human_time(self):
        self.assertEqual(human_time(0.5), "instantly")
        self.assertEqual(human_time(120), "2 minutes")


class TestCheckPassword(unittest.TestCase):
    def test_common_password_is_very_weak(self):
        report = check_password("password")
        self.assertEqual(report.score, 0)
        self.assertTrue(any("leaked" in w for w in report.warnings))

    def test_leetspeak_common_password_is_caught(self):
        self.assertEqual(check_password("P@ssw0rd").score, 0)

    def test_long_random_password_is_strong(self):
        report = check_password("v7#Lq!9zR2@mXp4&Kd")
        self.assertGreaterEqual(report.score, 3)
        self.assertEqual(report.warnings, [])

    def test_long_passphrase_is_strong(self):
        self.assertGreaterEqual(check_password("correct horse battery staple river").score, 3)

    def test_short_password_gets_length_suggestion(self):
        report = check_password("Tx9!")
        self.assertTrue(any("12 characters" in s for s in report.suggestions))


if __name__ == "__main__":
    unittest.main()

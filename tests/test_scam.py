import json
import os
import unittest

from scamcheck.check import check, verdict

with open(os.path.join(os.path.dirname(__file__), "cases.json")) as fh:
    CASES = json.load(fh)


class T(unittest.TestCase):
    def test_invented_cases(self):
        for kind, text, sender in CASES:
            with self.subTest(text=text):
                self.assertEqual(verdict(check(text, sender)) == "likely a scam", kind == "scam")

    def test_hostile_text(self):
        for text in ("", "http://[", "\x00" * 1000, "a." * 5000, "@" * 2000):
            check(text)


if __name__ == "__main__":
    unittest.main()

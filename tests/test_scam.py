import json
import os
import time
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
        start = time.time()
        check("a." * 10000 + " " + "a-" * 10000)
        self.assertLess(time.time() - start, 1)

    def test_review_cases(self):
        for t in ("Don't delay, send us your OTP to keep your account.",
                  "Never share your OTP. To cancel this charge, reply with your OTP."):
            self.assertEqual(verdict(check(t)), "likely a scam", t)
        for t, s in (("Eh did you top up your CPF already?", "+6591234567"),
                     ("Saw this on Shopee, cheaper here https://www.carousell.sg/p/1", ""),
                     ("DBS will never ask you to transfer money to a safe account.", "DBS")):
            self.assertNotEqual(verdict(check(t, s)), "likely a scam", t)
        for t in ("Log in at dbs.com-verify.ru", "Go to https://evil.ru\\.dbs.com.sg/login", "dbs-login.tk"):
            self.assertEqual(verdict(check(t)), "likely a scam", t)
        self.assertTrue(check("see rb.gy/x1y2"))

if __name__ == "__main__":
    unittest.main()

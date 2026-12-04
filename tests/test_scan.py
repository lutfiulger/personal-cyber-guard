"""Run with: python -m unittest discover tests

All values are synthetic. Keys are assembled at run time so that secret scanners do not flag this file.
"""
import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote

SCRIPT = Path(__file__).parent.parent / "skills" / "personal-cyber-guard" / "scripts" / "scan.py"


def fake_iban(country, body):
    """Build an IBAN with a valid checksum around an obviously fake account number."""
    number = int("".join(str(int(c, 36)) for c in body + country + "00"))
    return f"{country}{98 - number % 97:02d}{body}"


class ScanTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)

    def scan(self, text, profile=None, name="draft.txt"):
        data = text if isinstance(text, bytes) else text.encode("utf-8")
        target = self.dir / "share"
        target.mkdir(exist_ok=True)
        (target / name).write_bytes(data)
        command = [sys.executable, "-I", str(SCRIPT), str(target)]
        if profile is not None:
            path = self.dir / "profile.json"
            path.write_text(json.dumps(profile), encoding="utf-8")
            command += ["--profile", str(path)]
        result = subprocess.run(command, capture_output=True, encoding="utf-8")
        self.assertEqual(result.stderr, "")
        return result.returncode, result.stdout

    def test_finds_each_type_without_printing_the_value(self):
        cases = {
            "PRIVATE_KEY": "-----BEGIN RSA " + "PRIVATE KEY-----",
            "API_KEY": "ghp_" + "a1B2" * 9,
            "PASSWORD_IN_URL": "postgres://app:" + "hunter2hunter2@db/prod",
            "PASSWORD_OR_SECRET": "DB_PASSWORD=" + "correct-horse-battery",
            "IBAN": fake_iban("TR", "0" * 21 + "1"),
            "PAYMENT_CARD": "4242 4242 4242 4242",
            "TURKISH_ID": "10000000146",
            "EMAIL": "someone@" + "mail.co",
            "PHONE": "+1 202 555 0143",
        }
        for kind, value in cases.items():
            with self.subTest(kind):
                code, out = self.scan(f"x {value} y")
                self.assertEqual(code, 1)
                self.assertIn(f"  {kind}  ", out)
                self.assertNotIn(value, out)

    def test_ignores_placeholders_and_plain_text(self):
        code, out = self.scan(
            "mail test@example.com\npassword = os.environ['DB_PASSWORD']\nAPI_KEY=<your-key-here>\n"
            "[SPII_REDACTED: IBAN]\nreact@18.2.0 Order 12345678901 shipped in 2026\n")
        self.assertEqual(code, 0, out)

    def test_profile_terms_ignore_accents_separators_and_format(self):
        profile = {"entries": [
            {"type": "MY_NAME", "level": "ask", "match": "text", "values": ["Çağrı Örnek"]},
            {"type": "MY_PHONE", "level": "never", "match": "digits", "values": ["555 010 2030"]},
            {"type": "MY_BRAND", "level": "public", "match": "text", "values": ["Acme"]}]}
        for text in ("ÇAĞRI ÖRNEK'in notu", "/home/cagri-ornek/x", "cagriornek"):
            with self.subTest(text):
                self.assertIn("MY_NAME  level=ask", self.scan(text, profile)[1])
        self.assertIn("MY_PHONE  level=never", self.scan("(555) 010-20-30", profile)[1])
        self.assertEqual(self.scan("Acme", profile)[0], 0)

    def test_profile_terms_survive_encoding_and_line_breaks(self):
        profile = {"entries": [
            {"type": "MY_NAME", "level": "ask", "match": "text", "values": ["Çağrı Örnek"]},
            {"type": "MY_PHONE", "level": "never", "match": "digits", "values": ["555 010 2030"]}]}
        name = "Çağrı Örnek"
        cases = {
            "json": json.dumps(name), "url": quote(name), "html": name.encode("ascii", "xmlcharrefreplace").decode(),
            "base64": base64.b64encode(name.encode()).decode(), "tags": "<b>Çağrı</b> <i>Örnek</i>",
            "wrapped": "by Çağrı\n  Örnek", "invisible": "Çağ\u200brı Örnek", "suffix": "Çağrı Örneğin ve Çağrı Örnekin"}
        for kind, text in cases.items():
            with self.subTest(kind):
                self.assertIn("MY_NAME", self.scan(text, profile)[1])
        for text in ("tel=555%20010%2020%2030", "555 010\n2030"):
            with self.subTest(text):
                self.assertIn("MY_PHONE", self.scan(text, profile)[1])

    def test_empty_folder_is_not_reported_as_clean(self):
        result = subprocess.run([sys.executable, "-I", str(SCRIPT), str(self.dir)], capture_output=True)
        self.assertEqual(result.returncode, 2)

    def test_file_name_is_checked(self):
        profile = {"entries": [{"type": "MY_NAME", "level": "ask", "match": "text", "values": ["Jane Example"]}]}
        self.assertIn("file name  MY_NAME", self.scan("hello", profile, name="jane_example_cv.txt")[1])

    def test_utf16_is_read_and_binary_is_reported(self):
        self.assertEqual(self.scan("10000000146".encode("utf-16"))[0], 1)
        code, out = self.scan(b"\x89PNG\0\0")
        self.assertEqual(code, 2)
        self.assertIn("NOT CHECKED", out)

    def test_broken_profile_never_looks_clean(self):
        code, out = self.scan("hello", {"entries": [{"type": "X"}]})
        self.assertEqual(code, 2)
        self.assertIn("Nothing was scanned", out)


if __name__ == "__main__":
    unittest.main()

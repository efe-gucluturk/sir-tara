import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import sirtara as s  # noqa: E402

# Sahte sırlar çalışma anında parçalardan kurulur: bu dosyada gerçek görünümlü sır bulunmaz.
AWS = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
GH = "gh" + "p_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5"
PRIV = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
GOOG = "AI" + "za" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
PASS = "Zx9#" + "kQ2m" + "V7pL"


def names(text):
    return [n for _, _, n, _ in s.scan_text(text)]


class Tests(unittest.TestCase):
    def test_detects_known_formats(self):
        self.assertIn("AWS erişim anahtarı", names(f"id = {AWS}\n"))
        self.assertIn("GitHub token", names(f"t={GH}\n"))
        self.assertIn("Özel anahtar bloğu", names(PRIV + "\n"))
        self.assertIn("Google API anahtarı", names(f"k: {GOOG}\n"))

    def test_assignment_and_url_password(self):
        self.assertIn("Parola/sır ataması", names(f'db_password = "{PASS}"\n'))
        self.assertIn("URL içinde parola", names(f"postgres://admin:{PASS}@db.example.com/x\n"))

    def test_values_are_never_printed(self):
        for text in (f"x={AWS}\n", f"t={GH}\n", f'password = "{PASS}"\n', f"postgres://u:{PASS}@h/x\n"):
            for _, _, _, shown in s.scan_text(text):
                for secret in (AWS, GH, PASS):
                    self.assertNotIn(secret, shown)
                self.assertLessEqual(len(shown), 20)

    def test_placeholders_and_env_usage_not_flagged(self):
        pw, key, tok = "pass" + "word", "api" + "_key", "to" + "ken"
        safe = (f'{pw} = "change' + 'me"\n' + f'{key} = "<YOUR_KEY>"\n{tok} = os.environ["TOKEN"]\n'
                + f'{pw} = "' + 'x' * 12 + '"\n' + f'{key} = "your_api_key_here"\n' + f'{pw} = "' + 'a' * 12 + '"\n'
                + f'nopass = "NOPASSWD"\n' + f'{tok}_name = "some_value_name"\n' + f'postgres://user:{pw}@localhost/db\n')
        self.assertEqual(s.scan_text(safe), [])

    def test_ignore_marker(self):
        self.assertEqual(s.scan_text(f"x={AWS}  # sirtara:ignore\n"), [])

    def test_scan_directory_skips_git_and_binaries(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "a.py").write_text(f"KEY = '{AWS}'\n")
            (d / ".git").mkdir()
            (d / ".git" / "config").write_text(f"x={AWS}\n")
            (d / "b.bin").write_bytes(b"\x00\x01" + AWS.encode())
            (d / "c.png").write_text(AWS)
            r = s.scan_path(d)
            self.assertEqual([x[1] for x in r], ["a.py"])
            self.assertEqual(s.main([str(d)]), 1)
            (d / "a.py").write_text("print('temiz')\n")
            self.assertEqual(s.main([str(d)]), 0)

    def test_missing_path(self):
        self.assertEqual(s.main(["/olmayan/yol/xyz"]), 2)

    def test_adversarial_input_is_fast_and_safe(self):
        for payload in ("a" * 500000, "password=" + '"' * 100000, "://" * 50000, "eyJ" + "A" * 100000, "x" * 100000 + "=" * 1000,
                        "\x00" * 1000, ("key = '" + "a" * 50 + "'\n") * 5000):
            t = time.time()
            self.assertIsInstance(s.scan_text(payload), list)
            self.assertLess(time.time() - t, 5)


if __name__ == "__main__":
    unittest.main()

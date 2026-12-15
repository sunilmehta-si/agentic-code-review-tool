import unittest

from tests.helpers import ids


class BrokenCipher(unittest.TestCase):
    CASES = [
        ("crypto.py", "from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_ECB)\n"),
        ("crypto.py", "from Crypto.Cipher import DES3\nc = DES3.new(key, DES3.MODE_CBC, iv)\n"),
        ("crypto.py", "c = Cipher(algorithms.AES(key), modes.ECB())\n"),
        ("crypto.py", "c = Cipher(algorithms.TripleDES(key), modes.CBC(iv))\n"),
        ("enc.js", "const c = crypto.createCipheriv('aes-256-ecb', key, null)\n"),
        ("enc.ts", "const c = createDecipheriv(\"des-ede3-cbc\", key, iv)\n"),
        ("enc.js", "const c = crypto.createCipher('aes192', password)\n"),
        ("enc.go", "package x\nimport \"crypto/des\"\nfunc f(k []byte) { b, _ := des.NewTripleDESCipher(k); _ = b }\n"),
        ("enc.go", "package x\nimport \"crypto/rc4\"\nfunc f(k []byte) { c, _ := rc4.NewCipher(k); _ = c }\n"),
    ]

    def test_each_broken_cipher_or_ecb_use_is_reported(self):
        for path, src in self.CASES:
            self.assertIn("ACR-APP-027", ids(path, src, {"app", f"lang:{ {'py': 'python', 'js': 'javascript', 'ts': 'typescript', 'go': 'go'}[path.rsplit('.', 1)[1]] }"}), src)

    def test_authenticated_ciphers_go_tests_and_reviewed_lines_are_quiet(self):
        safe = [("crypto.py", "aes = AESGCM(key)\nc = Cipher(algorithms.AES(key), modes.GCM(iv))\n", "python"),
                ("enc.js", "const c = crypto.createCipheriv('aes-256-gcm', key, iv)\n", "javascript"),
                ("enc_test.go", "package x\nimport \"crypto/des\"\nfunc T() { des.NewCipher(nil) }\n", "go"),
                ("enc.go", "package x\nfunc f() { des.NewCipher(k) } // #nosec G405 -- legacy protocol\n", "go"),
                ("crypto.py", "c = DES.new(key, DES.MODE_CBC)  # nosec B304\n", "python")]
        for path, src, lang in safe:
            self.assertNotIn("ACR-APP-027", ids(path, src, {"app", f"lang:{lang}"}), src)

"""Create and check synthetic encrypted files with disposable recipient keys."""
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import unittest

OPENSSL = shutil.which("openssl")
SIZE = 4096
MARKER = "test-only-never-use-for-release"


def call(*args, data=b""):
    return subprocess.run([OPENSSL, *args], input=data, capture_output=True, timeout=30, check=True).stdout


def recipient(folder):
    key, cert = folder / "disposable.key", folder / "disposable.crt"
    call("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "1", "-subj", "/CN="+MARKER,
         "-keyout", key, "-out", cert, "-addext", "subjectKeyIdentifier=hash")
    return cert, key


def packet(result):
    raw = json.dumps(dict(purpose=MARKER, result=result, nonce=secrets.token_hex(32)),
                     sort_keys=True, separators=(",", ":")).encode() + b"\n"
    if len(raw) > SIZE:
        raise ValueError("too large")
    return raw.ljust(SIZE, b" ")


def wrap(cert, data):
    return call("cms", "-encrypt", "-binary", "-aes-256-gcm", "-outform", "DER", "-keyid",
                "-recip", cert, "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256",
                "-keyopt", "rsa_mgf1_md:sha256", data=data)


def unwrap(cert, key, data):
    # Never consume intermediate plaintext, only return the successful process output.
    return call("cms", "-decrypt", "-binary", "-inform", "DER", "-recip", cert, "-inkey", key, data=data)


class Carrier(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.recipient = recipient(Path(tmp.name))

    def test_no_plaintext_marker_or_length_class(self):
        cert, key = self.recipient
        lengths = set()
        for result in ("fixture-wait", "fixture-hold", "fixture-would-qualify"):
            data = packet(result)
            ciphertext = wrap(cert, data)
            lengths.add(len(ciphertext))
            self.assertNotIn(MARKER.encode(), ciphertext)
            self.assertNotIn(result.encode(), ciphertext)
            self.assertEqual(unwrap(cert, key, ciphertext), data)
            self.assertNotEqual(wrap(cert, data), ciphertext)
        self.assertEqual(len(lengths), 1)
        print("One envelope size for all three fixtures:", lengths.pop())

    def test_only_complete_delivery_to_test_recipient(self):
        cert, key = self.recipient
        msg = wrap(cert, packet("fixture-hold"))
        with tempfile.TemporaryDirectory() as other:
            with self.assertRaises(subprocess.CalledProcessError):
                unwrap(*recipient(Path(other)), msg)
        with self.assertRaises(subprocess.CalledProcessError):
            unwrap(cert, key, msg[:-1])
        with self.assertRaises(ValueError):
            packet("x" * SIZE)


if __name__ == "__main__":
    unittest.main()

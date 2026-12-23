"""Create and check synthetic encrypted files with disposable recipient keys."""
import base64
import hashlib
import json
from pathlib import Path
import re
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


def packet(result, **context):
    raw = json.dumps(dict(purpose=MARKER, result=result, nonce=secrets.token_hex(32), **context),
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


def delivery(inputs, run_id, revision):
    challenge = inputs["challenge"]
    if not re.fullmatch("[a-f0-9]{64}", challenge) or len(inputs["certificate"]) > 4096:
        raise ValueError("invalid test inputs")
    der = base64.b64decode(inputs["certificate"], validate=True)
    data = packet("fixture-no-authority", challenge=challenge, run_id=run_id,
                  revision=revision, recipient_sha256=hashlib.sha256(der).hexdigest())
    with tempfile.TemporaryDirectory() as tmp:
        cert = Path(tmp) / "recipient.pem"
        cert.write_bytes(call("x509", "-inform", "DER", "-outform", "PEM", data=der))
        return wrap(cert, data)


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

    def test_delivery_binds_recipient_and_run(self):
        cert, key = self.recipient
        der = call("x509", "-in", cert, "-outform", "DER")
        inputs = dict(certificate=base64.b64encode(der).decode(), challenge="a" * 64)
        raw = unwrap(cert, key, delivery(inputs, "42", "b" * 40))
        self.assertEqual(len(raw), SIZE)
        payload = json.loads(raw)
        self.assertRegex(payload.pop("nonce"), r"^[0-9a-f]{64}$")
        self.assertEqual(payload, dict(purpose=MARKER, result="fixture-no-authority",
                                      challenge="a" * 64, run_id="42", revision="b" * 40,
                                      recipient_sha256=hashlib.sha256(der).hexdigest()))
        for invalid in (dict(challenge=""), dict(certificate="!"), dict(certificate="A" * 4097)):
            with self.assertRaises(ValueError):
                delivery({**inputs, **invalid}, "42", "b" * 40)


if __name__ == "__main__":
    unittest.main()

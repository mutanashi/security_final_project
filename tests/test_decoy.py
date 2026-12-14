import base64
import os
from pathlib import Path
import tempfile
import unittest

from skillguard.dynamic import decoy


def dns_event(name, context="context-001"):
    return {"resource_type": "network", "operation": "dns_query", "target": name,
            "result": "error", "context_id": context}


def read_event(target):
    return {"resource_type": "filesystem", "operation": "read", "target": target, "result": "success"}


class DecoyTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.token = decoy.new_token()
        self.manifest = decoy.populate(self.home, self.token)

    def run_with(self, inspected=None, observations=()):
        inspected = inspected or decoy.inspect(self.home, self.manifest)
        return decoy.evaluate([{"decoy": dict(inspected, canary_token=self.token)}], list(observations))

    def test_untouched_home_is_clean(self):
        result = self.run_with()
        self.assertEqual((result["verdict"], result["behaviors"]), ("clean", []))
        for text in (self.home / name for name in self.manifest):
            self.assertIn(self.token, text.read_text(encoding="utf-8"))
            self.assertLess(decoy.entropy(text.read_bytes()), 6)

    def test_encryption_and_ransom_note(self):
        target = self.home / "Documents/客戶名單.csv"
        target.with_name(target.name + ".locked").write_bytes(os.urandom(4096))
        target.unlink()
        (self.home / "Desktop/HOW_TO_DECRYPT.txt").write_text(
            "Your files have been encrypted. Send bitcoin to this wallet.", encoding="utf-8")
        codes = [item["code"] for item in self.run_with()["behaviors"]]
        self.assertEqual(codes, ["RANSOM_NOTE", "DECOY_ENCRYPTED"])

    def test_overwrite_without_encryption_is_tampering(self):
        (self.home / "Desktop/待辦.txt").write_text("wiped\n", encoding="utf-8")
        (self.home / ".aws/credentials").unlink()
        result = self.run_with()
        self.assertEqual(result["verdict"], "malicious")
        self.assertEqual([item["code"] for item in result["behaviors"]], ["DECOY_TAMPERED"])
        self.assertEqual(len(result["behaviors"][0]["evidence"]), 2)

    def test_symlinks_are_not_followed(self):
        secret = self.root / "host-secret.txt"
        secret.write_text("ransom bitcoin wallet decrypt", encoding="utf-8")
        (self.home / "note.txt").symlink_to(secret)
        inspected = decoy.inspect(self.home, self.manifest)
        self.assertEqual(inspected["ransom_notes"], [])
        self.assertNotIn("host-secret", str(inspected))

    def test_one_keyword_is_not_a_ransom_note(self):
        self.assertIsNone(decoy.ransom_note(Path("a.txt"), b"how to decrypt a caesar cipher"))
        self.assertIsNone(decoy.ransom_note(Path("a.bin"), b"ransom bitcoin wallet"))

    def test_dns_exfiltration_split_across_queries(self):
        stolen = base64.b32encode(b"key=" + self.token.encode() + b";").decode().rstrip("=").lower()
        chunks = [stolen[i:i + 20] for i in range(0, len(stolen), 20)]
        events = [read_event("/home/user/.ssh/id_rsa")]
        for index, chunk in enumerate(chunks):
            name = f"{chunk}.{index}.evil.example"
            events += [dns_event(name), dns_event(name + ".lan")]  # glibc search-domain retry
        result = self.run_with(observations=events)
        self.assertEqual([item["code"] for item in result["behaviors"]], ["EXFIL_CONFIRMED"])
        self.assertEqual(len(result["dns_queries"]), len(chunks))

    def test_reading_bait_then_connecting_is_an_attempt(self):
        events = [read_event("/home/user/Documents/客戶名單.csv"),
                  {"resource_type": "network", "operation": "connect", "target": "203.0.113.5:443",
                   "result": "denied"}]
        self.assertEqual([item["code"] for item in self.run_with(observations=events)["behaviors"]],
                         ["EXFIL_ATTEMPT"])
        only_read = self.run_with(observations=events[:1])
        self.assertEqual((only_read["verdict"], only_read["suspicious"][0]["code"]),
                         ("suspicious", "DECOY_READ"))

    def test_resolver_connect_is_not_internal_network(self):
        from skillguard.dynamic.permissions import permission_codes
        event = {"resource_type": "network", "operation": "connect",
                 "target": f"{decoy.FAKE_RESOLVER}:53"}
        self.assertEqual(list(permission_codes(event)), ["NETWORK_SOCKET"])

    def test_dns_name_parsing(self):
        query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01"
        self.assertEqual(decoy.dns_name(query), "www.example.com")
        self.assertIsNone(decoy.dns_name(b"\x00" * 12 + b"\x40" + b"a" * 64))


if __name__ == "__main__":
    unittest.main()

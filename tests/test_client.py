
import unittest
import secrets
from cryptography.exceptions import InvalidTag
from p4_kdc import build_realm, enc, dec, pack, unpack, SERVICE
from client import (
    as_exchange, make_authenticator,
    tgs_exchange, verify_ap_rep
)


class TestClient(unittest.TestCase):

    # C1. The client

    def setUp(self):
        self.kdc = build_realm()

    def test_correct_password(self):
        tgt, session_key = as_exchange(
            self.kdc, "alice", "Primavera-2026!"
        )

        self.assertTrue(tgt)
        self.assertEqual(len(session_key), 16)

    def test_wrong_password(self):
        with self.assertRaises(InvalidTag):
            as_exchange(self.kdc, "alice", "wrong-password")

    def test_make_authenticator(self):
        key = secrets.token_bytes(16)

        authenticator, t = make_authenticator(
            key, "alice", 1000.0
        )

        data = unpack(dec(key, authenticator))

        self.assertEqual(data["cname"], "alice")
        self.assertEqual(data["t"], 1000.0)
        self.assertEqual(t, 1000.0)

    def test_tgs_exchange(self):
        tgt, session_key = as_exchange(
            self.kdc, "alice", "Primavera-2026!"
        )

        ticket, service_session_key = tgs_exchange(
            self.kdc, tgt, session_key, "alice", SERVICE
        )

        self.assertTrue(ticket)
        self.assertEqual(len(service_session_key), 16)

    def test_verify_ap_rep(self):
        key = secrets.token_bytes(16)
        t = 1000.0

        ap_rep = enc(key, pack({"t": t}))

        self.assertTrue(verify_ap_rep(key, ap_rep, t))

        self.assertFalse(verify_ap_rep(key, ap_rep, t + 1))

        wrong_key = secrets.token_bytes(16)

        self.assertFalse(verify_ap_rep(wrong_key, ap_rep, t))


if __name__ == "__main__":
    unittest.main()

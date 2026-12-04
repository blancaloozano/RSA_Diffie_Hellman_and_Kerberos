
import unittest
import secrets
import time
from p4_kdc import build_realm, SERVICE, SERVICE_PASSWORD
from client import (
    as_exchange, tgs_exchange,
    make_authenticator, verify_ap_rep
)
from service import Service


class TestService(unittest.TestCase):

    # C2. The service

    def setUp(self):
        kdc = build_realm()

        tgt, session_key = as_exchange(
            kdc, "alice", "Primavera-2026!"
        )

        self.ticket, self.service_session_key = tgs_exchange(
            kdc, tgt, session_key, "alice", SERVICE
        )

        self.service = Service(SERVICE, SERVICE_PASSWORD)
        self.now = time.time()

    def test_valid_authenticator(self):
        authenticator, t = make_authenticator(
            self.service_session_key, "alice", self.now
        )

        cname, ap_rep = self.service.accept(
            self.ticket, authenticator, self.now
        )

        self.assertEqual(cname, "alice")

        self.assertTrue(
            verify_ap_rep(self.service_session_key, ap_rep, t)
        )

    def test_wrong_client_name(self):
        authenticator, t = make_authenticator(
            self.service_session_key, "bob", self.now
        )

        with self.assertRaises(PermissionError):
            self.service.accept(
                self.ticket, authenticator, self.now
            )

    def test_timestamp_301_seconds_future(self):
        authenticator, t = make_authenticator(
            self.service_session_key, "alice", self.now + 301
        )

        with self.assertRaises(PermissionError):
            self.service.accept(
                self.ticket, authenticator, self.now
            )

    def test_timestamp_120_seconds_future(self):
        authenticator, t = make_authenticator(
            self.service_session_key, "alice", self.now + 120
        )

        cname, ap_rep = self.service.accept(
            self.ticket, authenticator, self.now
        )

        self.assertEqual(cname, "alice")

    def test_wrong_session_key(self):
        wrong_key = secrets.token_bytes(16)

        authenticator, t = make_authenticator(
            wrong_key, "alice", self.now
        )

        with self.assertRaises(PermissionError):
            self.service.accept(
                self.ticket, authenticator, self.now
            )
    
    # C3. The replay cache

    def test_replay_rejected(self):
        authenticator, t = make_authenticator(
            self.service_session_key, "alice", self.now
        )

        self.service.accept(
            self.ticket, authenticator, self.now
        )

        with self.assertRaises(PermissionError):
            self.service.accept(
                self.ticket, authenticator, self.now + 1
            )

    def test_fresh_authenticator_accepted(self):
        authenticator, t = make_authenticator(
            self.service_session_key, "alice", self.now
        )

        self.service.accept(
            self.ticket, authenticator, self.now
        )

        fresh_authenticator, t = make_authenticator(
            self.service_session_key, "alice", self.now + 1
        )

        cname, ap_rep = self.service.accept(
            self.ticket, fresh_authenticator, self.now + 1
        )

        self.assertEqual(cname, "alice")

    def test_expired_cache_entries_removed(self):
        authenticator, t = make_authenticator(
            self.service_session_key, "alice", self.now
        )

        self.service.accept(
            self.ticket, authenticator, self.now
        )

        fresh_authenticator, t = make_authenticator(
            self.service_session_key, "alice", self.now + 301
        )

        self.service.accept(
            self.ticket, fresh_authenticator, self.now + 301
        )

        self.assertNotIn(
            authenticator, self.service.replay_cache
        )

        self.assertEqual(len(self.service.replay_cache), 1)

    def test_future_authenticator_retention(self):
        authenticator, t = make_authenticator(
            self.service_session_key, "alice", self.now + 300
        )

        self.service.accept(
            self.ticket, authenticator, self.now
        )

        with self.assertRaisesRegex(
            PermissionError, "Replay detected"
        ):
            self.service.accept(
                self.ticket, authenticator, self.now + 600
            )



if __name__ == "__main__":
    unittest.main()


import unittest
from rsa import is_probable_prime
from dh import safe_prime, dh_keypair, dh_shared


class TestDH(unittest.TestCase):

    # B1. The exchange

    def test_published_values(self):
        p = 23
        g = 5

        alice_private = 6
        bob_private = 15

        alice_public = pow(g, alice_private, p)
        bob_public = pow(g, bob_private, p)

        self.assertEqual(alice_public, 8)
        self.assertEqual(bob_public, 19)

        self.assertEqual(
            dh_shared(p, bob_public, alice_private), 2
        )

        self.assertEqual(
            dh_shared(p, alice_public, bob_private), 2
        )

    def test_invalid_public_values(self):
        p = 23

        for value in (-1, 0, 1, p - 1, p, p + 1):
            with self.assertRaises(ValueError):
                dh_shared(p, value, 6)

    def test_safe_prime(self):
        p = safe_prime(64)
        q = (p - 1) // 2

        self.assertEqual(p.bit_length(), 64)
        self.assertTrue(is_probable_prime(p))
        self.assertTrue(is_probable_prime(q))

    def test_dh_exchange(self):
        p = safe_prime(64)
        g = 2

        alice_private, alice_public = dh_keypair(p, g)
        bob_private, bob_public = dh_keypair(p, g)

        alice_shared = dh_shared(p, bob_public, alice_private)
        bob_shared = dh_shared(p, alice_public, bob_private)

        self.assertEqual(alice_shared, bob_shared)


if __name__ == "__main__":
    unittest.main()

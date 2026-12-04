
import unittest
from rsa import generate_keypair, sign
from mitm import hash_integer, verify_signed_public


class TestMITM(unittest.TestCase):

    # B2. Mallory in the middle, and the fix

    def test_signed_public_value(self):
        pub, priv = generate_keypair(1024)

        public_value = 19

        h = int.from_bytes(
            hash_integer(public_value), "big"
        ) % pub[0]

        signature = sign(priv, h)

        self.assertTrue(
            verify_signed_public(pub, public_value, signature)
        )

    def test_modified_public_value(self):
        pub, priv = generate_keypair(1024)

        public_value = 19

        h = int.from_bytes(
            hash_integer(public_value), "big"
        ) % pub[0]

        signature = sign(priv, h)

        self.assertFalse(
            verify_signed_public(pub, 8, signature)
        )


if __name__ == "__main__":
    unittest.main()

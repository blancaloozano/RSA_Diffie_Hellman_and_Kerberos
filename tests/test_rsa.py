
import unittest
import secrets
from basics import modinv
from rsa import (
    is_probable_prime, random_prime, generate_keypair,
    encrypt, decrypt, sign, verify, forge_product
)


class TestRSA(unittest.TestCase):

    # A1. Primality and key generation

    def test_published_values(self):
        self.assertFalse(is_probable_prime(561))
        self.assertFalse(is_probable_prime(2**67 - 1))
        self.assertTrue(is_probable_prime(2**89 - 1))
        self.assertTrue(is_probable_prime(2**127 - 1))

    def test_carmichael_numbers(self):
        for n in (561, 1105, 1729):
            self.assertFalse(is_probable_prime(n))

    def test_primes_below_10000(self):
        primes = []

        # Generate the reference list using trial division
        for n in range(2, 10000):
            if all(n % d != 0 for d in range(2, int(n**0.5) + 1)):
                primes.append(n)

        for n in range(10000):
            self.assertEqual(is_probable_prime(n), n in primes)

    def test_random_prime(self):
        p = random_prime(128)

        self.assertEqual(p.bit_length(), 128)
        self.assertTrue(is_probable_prime(p))

    def test_generate_keypair(self):
        pub, priv = generate_keypair(1024)

        self.assertEqual(pub[0].bit_length(), 1024)
        self.assertEqual(pub[0], priv[0])
        self.assertEqual(pub[1], 65537)


    # A2. Encrypt and decrypt

    def test_toy_key(self):
        p = 61
        q = 53
        n = p * q
        phi = (p - 1) * (q - 1)

        self.assertEqual(n, 3233)
        self.assertEqual(phi, 3120)
        self.assertEqual(modinv(17, phi), 2753)

        pub = (3233, 17)
        priv = (3233, 2753)

        self.assertEqual(encrypt(pub, 65), 2790)
        self.assertEqual(decrypt(priv, 2790), 65)

    def test_encrypt_invalid_message(self):
        pub = (3233, 17)

        for m in (-1, 3233, 3234):
            with self.assertRaises(ValueError):
                encrypt(pub, m)

    def test_rsa_round_trip(self):
        pub, priv = generate_keypair(2048)

        for _ in range(50):
            m = secrets.randbelow(pub[0])
            c = encrypt(pub, m)

            self.assertEqual(decrypt(priv, c), m)

    def test_sign_and_verify(self):
        pub = (3233, 17)
        priv = (3233, 2753)

        m = 65
        s = sign(priv, m)

        self.assertTrue(verify(pub, m, s))
        self.assertFalse(verify(pub, m + 1, s))

    
    # A3. Textbook RSA is malleable

    def test_forge_product(self):
        pub = (3233, 17)
        priv = (3233, 2753)

        m1 = 2
        m2 = 3

        s1 = sign(priv, m1)
        s2 = sign(priv, m2)

        self.assertEqual(s1, 1027)
        self.assertEqual(s2, 1857)

        m, s = forge_product(pub, m1, s1, m2, s2)

        self.assertEqual(m, 6)
        self.assertEqual(s, 2902)

        self.assertEqual(s, sign(priv, m))
        self.assertTrue(verify(pub, m, s))


if __name__ == "__main__":
    unittest.main()


import unittest
from rsa import is_probable_prime, random_prime, generate_keypair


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


if __name__ == "__main__":
    unittest.main()

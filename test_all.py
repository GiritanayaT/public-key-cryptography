import unittest

import rsa
import elgamal
import diffie_hellman
import digital_signatures

# ---- Small adapters for the project modules' public interfaces ----

def rsa_keys(bits=1024):
    return rsa.generate_rsa_keypair(bits=bits)


def signature_keys(bits=1024):
    return digital_signatures.generate_signature_keypair(bits=bits)


def elgamal_keys(p, g, q=None):
    return elgamal.generate_elgamal_keys(p, g, q)


def dh_parameters(bits=32):
    # diffie_hellman.generate_safe_prime returns (p, q, g).
    return diffie_hellman.generate_safe_prime(bits=bits)


def show(value, limit=120):
    """Keep summaries useful without dumping long ciphertexts/messages."""
    text = repr(value)
    return text if len(text) <= limit else text[:limit - 3] + "..."


class ProjectTestCase(unittest.TestCase):
    # Print a readable [PASS] summary line alongside standard unittest assertions.
    def report(self, name, inputs, expected, actual):
        print("[PASS] {} | inputs={} | expected={} | actual={}".format(
            name, show(inputs), show(expected), show(actual)), flush=True)

    def check_equal(self, name, inputs, expected, actual):
        self.assertEqual(expected, actual, "{}: inputs={}".format(name, inputs))
        self.report(name, inputs, expected, actual)

    def check_true(self, name, inputs, actual):
        self.assertTrue(actual, "{}: inputs={}".format(name, inputs))
        self.report(name, inputs, True, actual)

    def check_raises(self, name, inputs, exception, call):
        with self.assertRaises(exception):
            call()
        self.report(name, inputs, exception.__name__, "raised {}".format(exception.__name__))


class SmallNumericalExamples(ProjectTestCase):
    """Hand-checkable numeric examples independent of generated keys."""

    def test_rsa_textbook_example(self):
        # Small textbook numbers so we can verify RSA math by hand.
        p, q, e, m = 61, 53, 17, 65
        n = p * q
        d = rsa.mod_inverse(e, (p - 1) * (q - 1))
        pub, priv = {"n": n, "e": e}, {"n": n, "d": d}
        ciphertext = rsa.textbook_rsa_encrypt(m, pub)
        recovered = rsa.textbook_rsa_decrypt(ciphertext, priv)
        self.check_equal("RSA textbook ciphertext", (p, q, e, m), 2790, ciphertext)
        self.check_equal("RSA textbook recovery", ciphertext, m, recovered)

    def test_elgamal_textbook_example(self):
        p, g, a, b, m = 31, 3, 8, 18, 15
        h = elgamal.mod_exp(g, a, p)
        ciphertext = (elgamal.mod_exp(g, b, p),
                      m * elgamal.mod_exp(h, b, p) % p)
        recovered = ciphertext[1] * elgamal.mod_inverse(
            elgamal.mod_exp(ciphertext[0], a, p), p) % p
        self.check_equal("ElGamal textbook ciphertext", (p, g, a, b, m), (4, 30), ciphertext)
        self.check_equal("ElGamal textbook recovery", ciphertext, m, recovered)

    def test_diffie_hellman_example(self):
        p, g, a, b = 23, 5, 6, 15
        alice_public = diffie_hellman.mod_exp(g, a, p)
        bob_public = diffie_hellman.mod_exp(g, b, p)
        alice_secret = diffie_hellman.mod_exp(bob_public, a, p)
        bob_secret = diffie_hellman.mod_exp(alice_public, b, p)
        self.check_equal("DH Alice shared secret", (p, g, a, b), 2, alice_secret)
        self.check_equal("DH Bob shared secret", (p, g, a, b), 2, bob_secret)
        self.check_equal("DH parties agree", (alice_secret, bob_secret), True,
                         alice_secret == bob_secret)

    def test_raw_integer_signature_example(self):
        p, q, e, m = 61, 53, 17, 65
        n = p * q
        d = digital_signatures.mod_inverse(e, (p - 1) * (q - 1))
        pub, priv = {"n": n, "e": e}, {"n": n, "d": d}
        signature = digital_signatures.textbook_rsa_sign(m, priv)
        valid = digital_signatures.textbook_rsa_verify(m, signature, pub)
        self.check_equal("Raw integer signature", (p, q, e, m), 588,
                         signature)
        self.check_equal("Raw integer signature verifies", (m, signature), True, valid)


class RandomizedEncryptionAndText(ProjectTestCase):
    """Generated-key checks for varied text lengths and randomized encryption."""

    @classmethod
    def setUpClass(cls):
        # Generate test keys once per test class so tests run faster.
        cls.rsa_pub, cls.rsa_priv = rsa_keys(1024)
        cls.elgamal_p, cls.elgamal_q, cls.elgamal_g = elgamal.generate_elgamal_parameters(32)
        cls.elgamal_pub, cls.elgamal_priv = elgamal_keys(
            cls.elgamal_p, cls.elgamal_g, cls.elgamal_q)

    def messages(self):
        return ("", "x", "short ASCII", "Unicode: café, 東京, 🔐🙂",
                "Long multi-block message: Ελληνικά, emoji 🚀, and text. " * 24)

    def test_rsa_oaep_round_trips_varied_messages(self):
        for message in self.messages():
            with self.subTest(message=message[:30]):
                ciphertext = rsa.rsa_oaep_encrypt(message, self.rsa_pub)
                actual = rsa.rsa_oaep_decrypt(ciphertext, self.rsa_priv)
                self.check_equal("RSA-OAEP text round-trip", message, message, actual)

    def test_rsa_oaep_randomized_ciphertexts(self):
        message = "same RSA message twice"
        first = rsa.rsa_oaep_encrypt(message, self.rsa_pub)
        second = rsa.rsa_oaep_encrypt(message, self.rsa_pub)
        # Probabilistic padding should make two encryptions of the same text look different.
        self.check_true("RSA-OAEP fresh randomness", message, first != second)
        self.check_equal("RSA-OAEP first decrypt", first, message,
                         rsa.rsa_oaep_decrypt(first, self.rsa_priv))
        self.check_equal("RSA-OAEP second decrypt", second, message,
                         rsa.rsa_oaep_decrypt(second, self.rsa_priv))

    def test_rsa_oaep_tampered_ciphertext_raises_value_error(self):
        message = "OAEP tampering check"
        ciphertext = list(rsa.rsa_oaep_encrypt(message, self.rsa_pub))
        # Flip one bit in the ciphertext to verify tampering is caught.
        ciphertext[0] ^= 1
        self.check_raises("RSA-OAEP tampered ciphertext rejected", message, ValueError,
                          lambda: rsa.rsa_oaep_decrypt(ciphertext, self.rsa_priv))

    def test_elgamal_round_trips_varied_messages(self):
        for message in self.messages():
            with self.subTest(message=message[:30]):
                ciphertext = elgamal.elgamal_encrypt(message, self.elgamal_pub)
                actual = elgamal.elgamal_decrypt(ciphertext, self.elgamal_priv,
                                                 self.elgamal_pub)
                self.check_equal("ElGamal subgroup text round-trip", message, message, actual)

    def test_elgamal_randomized_ciphertexts(self):
        message = "same ElGamal message twice"
        first = elgamal.elgamal_encrypt(message, self.elgamal_pub)
        second = elgamal.elgamal_encrypt(message, self.elgamal_pub)
        self.check_true("ElGamal fresh ephemeral exponents", message, first != second)
        self.check_equal("ElGamal first decrypt", first, message,
                         elgamal.elgamal_decrypt(first, self.elgamal_priv, self.elgamal_pub))
        self.check_equal("ElGamal second decrypt", second, message,
                         elgamal.elgamal_decrypt(second, self.elgamal_priv, self.elgamal_pub))

    def test_elgamal_tampered_ciphertext_does_not_recover_original(self):
        message = "tamper detection target"
        ciphertext = elgamal.elgamal_encrypt(message, self.elgamal_pub)
        changed = list(ciphertext)
        c1, c2 = changed[0]
        changed[0] = (c1, (c2 + 1) % self.elgamal_p)
        try:
            actual = elgamal.elgamal_decrypt(changed, self.elgamal_priv, self.elgamal_pub)
        except ValueError:
            actual = "ValueError"
        self.check_true("ElGamal tampering changes/rejects plaintext", message,
                        actual == "ValueError" or actual != message)


class DiffieHellmanProperties(ProjectTestCase):
    def test_generated_safe_prime_exchange_and_hkdf_agreement(self):
        p, q, g = dh_parameters(32)
        alice_private, alice_public = diffie_hellman.generate_private_public(p, g, q)
        bob_private, bob_public = diffie_hellman.generate_private_public(p, g, q)
        alice_secret = diffie_hellman.compute_shared_secret(bob_public, alice_private, p, q)
        bob_secret = diffie_hellman.compute_shared_secret(alice_public, bob_private, p, q)
        self.check_equal("DH generated parties share secret", (p.bit_length(), q.bit_length()),
                         alice_secret, bob_secret)
        alice_key = diffie_hellman.derive_shared_key(alice_secret, p, info=b"test context")
        bob_key = diffie_hellman.derive_shared_key(bob_secret, p, info=b"test context")
        self.check_equal("DH HKDF keys agree", "same secret and context", alice_key, bob_key)
        self.check_equal("DH HKDF output length", "SHA-256 key", 32, len(alice_key))

    def test_rfc3526_group14_available(self):
        p = diffie_hellman.RFC3526_GROUP14_P
        q = diffie_hellman.RFC3526_GROUP14_Q
        g = diffie_hellman.RFC3526_GROUP14_G
        self.check_equal("RFC 3526 Group 14 modulus size", "Group 14", 1536, p.bit_length())
        self.check_equal("RFC 3526 subgroup relation", "q=(p-1)//2", (p - 1) // 2, q)
        self.check_true("RFC 3526 generator in subgroup", (g, q),
                        diffie_hellman.mod_exp(g, q, p) == 1)


class DigitalSignatureProperties(ProjectTestCase):
    @classmethod
    def setUpClass(cls):
        cls.pub, cls.priv = signature_keys(1024)

    def test_pss_signatures_for_varied_messages(self):
        messages = ("", "x", "short ASCII", "Unicode: café, 東京, 🔐🙂",
                    "Several sentences make a longer message. It includes punctuation. " * 10,
                    b"binary message")
        for message in messages:
            with self.subTest(message=show(message, 30)):
                signature = digital_signatures.sign_message(message, self.priv)
                self.check_true("RSA-PSS valid signature", message,
                                digital_signatures.verify_signature(message, signature, self.pub))

    def test_modified_message_signature_and_public_key_fail(self):
        message = "signed message for negative tests"
        signature = digital_signatures.sign_message(message, self.priv)
        wrong_message = message + " modified"
        wrong_signature = (signature + 1) % self.pub["n"]
        wrong_pub = {"n": self.pub["n"], "e": 3}
        # Negative tests: changing the message, signature, or public key must fail verification.
        self.check_equal("RSA-PSS modified message rejected", wrong_message, False,
                         digital_signatures.verify_signature(wrong_message, signature, self.pub))
        self.check_equal("RSA-PSS modified signature rejected", wrong_signature, False,
                         digital_signatures.verify_signature(message, wrong_signature, self.pub))
        self.check_equal("RSA-PSS wrong public key rejected", wrong_pub, False,
                         digital_signatures.verify_signature(message, signature, wrong_pub))


class BoundariesAndInvalidInputs(ProjectTestCase):
    def test_mod_inverse_rejects_non_coprime_values(self):
        self.check_raises("RSA modular inverse rejects gcd != 1", (6, 12), ValueError,
                          lambda: rsa.mod_inverse(6, 12))
        self.check_raises("ElGamal modular inverse rejects gcd != 1", (6, 12), ValueError,
                          lambda: elgamal.mod_inverse(6, 12))

    def test_rsa_rejects_small_oaep_modulus_and_out_of_range_integer(self):
        self.check_raises("OAEP rejects too-small modulus", {"k": 64}, ValueError,
                          lambda: rsa.oaep_pad(b"x", 64))
        self.check_raises("Textbook RSA rejects m >= n", {"m": 3233, "n": 3233}, ValueError,
                          lambda: rsa.textbook_rsa_encrypt(3233, {"n": 3233, "e": 17}))

    def test_elgamal_rejects_invalid_ciphertext_and_key(self):
        pub, priv = elgamal_keys(31, 3)
        self.check_raises("ElGamal rejects out-of-range c1", {"p": 31, "c1": 31}, ValueError,
                          lambda: elgamal.elgamal_decrypt([(31, 1)], priv, pub))
        self.check_raises("ElGamal rejects invalid safe-prime tuple", {"p": 31, "g": 3, "q": 11}, ValueError,
                          lambda: elgamal.generate_elgamal_keys(31, 3, 11))

    def test_dh_rejects_invalid_and_small_subgroup_public_values(self):
        self.check_raises("DH rejects trivial public value one", {"p": 23, "pub": 1}, ValueError,
                          lambda: diffie_hellman.validate_peer_public(1, 23, subgroup=False))
        # In the safe-prime subgroup of p=23, nontrivial order-2 value 22 is not accepted.
        self.check_raises("DH rejects small-subgroup value", {"p": 23, "q": 11, "pub": 22}, ValueError,
                          lambda: diffie_hellman.validate_peer_public(22, 23, 11, subgroup=True))


def run_suite():
    suite = unittest.defaultTestLoader.loadTestsFromModule(__import__(__name__))
    result = unittest.TextTestRunner(verbosity=2, buffer=False).run(suite)
    print("\nSummary: {} tests run; {} failures; {} errors.".format(
        result.testsRun, len(result.failures), len(result.errors)))
    return result


if __name__ == "__main__":
    unittest.main(verbosity=2, buffer=False)
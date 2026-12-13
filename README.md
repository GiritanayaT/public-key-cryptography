# Public-Key Cryptography Final Project
Python implementations of RSA, ElGamal, Diffie-Hellman and RSA-PSS Digital Signatures using only the Python 3 standard library ('secrets', 'hashlib', 'hmac', 'math', 'unittest'). No external packages needed.

## Files
-'rsa.py'— RSA key generation, textbook RSA and RSA-OAEP encryption/decryption
-'elgamal.py'— ElGamal safe-prime setup, subgroup text encoding and encryption/decryption
-'diffie_hellman.py' — Diffie-Hellman key exchange, public-key validation and HKDF-SHA256
-'digital_signatures.py'— Raw RSA signing and RSA-PSS (SHA-256) signing/verification
-'test_all.py'— Automated test suite (18 tests covering all four modules)

## How to Run
Run all tests:
bash
python3 test_all.py
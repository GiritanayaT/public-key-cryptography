# 🔐 Public-Key Cryptography from Scratch (Python)

Pure-Python implementations of core public-key cryptographic algorithms, complete with mathematical complexity analysis, security validation and an automated unit test suite.

## 📂 Project Structure
* **`rsa.py`** — RSA key generation, UTF-8 text blocking, fast modular exponentiation and OAEP padding (`0.1.23`, `0.1.24`).
* **`elgamal.py`** — ElGamal cryptosystem over prime moduli with fresh ephemeral randomness per block (`0.1.24`).
* **`diffie_hellman.py`** — Diffie–Hellman key exchange with safe primes, subgroup validation and HKDF key derivation (`0.1.25`).
* **`digital_signatures.py`** — RSA-PSS digital signatures using SHA-256 and random salts for authentication and integrity (`0.1.26`).
* **`test_all.py`** — Unit test suite (18 tests) covering hand-verified examples, 1024-bit keys, Unicode/multi-block messages and tampering detection (`0.1.27`).
* **`Final project report .pdf`** — Full write-up covering mathematical proofs, bit-operation time/space complexity and security limitations (`0.1.23`–`0.1.27`).

## 🚀 How to Run
Run the test suite or any individual module using Python 3 (standard library only):
```bash
python3 test_all.py
python3 rsa.py
python3 elgamal.py
python3 diffie_hellman.py
python3 digital_signatures.py
```

> ⚠️ **Disclaimer:** Built strictly for educational demonstration uses pure Python without constant-time protections and should not be used to secure real confidential data.

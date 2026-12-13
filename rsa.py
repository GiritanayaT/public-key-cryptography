import hashlib
import hmac
import math
import secrets


def mod_exp(base, exp, mod):
    """Return base**exp modulo mod using square-and-multiply."""
    if mod <= 0:
        raise ValueError("modulus must be positive")
    if exp < 0:
        raise ValueError("exponent must be non-negative")
    result = 1 % mod
    base %= mod
    # Process exponent bits from right to left so large exponents stay fast.
    while exp:
        if exp & 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return result


def extended_gcd(a, b):
    """Iterative extended Euclid; return (g, x, y) with ax + by = g."""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    # Keep gcd non-negative and flip Bezout signs if needed.
    if old_r < 0:
        old_r, old_s, old_t = -old_r, -old_s, -old_t
    return old_r, old_s, old_t


def mod_inverse(a, m):
    """Return the inverse of a modulo m, or raise ValueError if none exists."""
    if m <= 1:
        raise ValueError("modulus must be greater than one")
    gcd, x, _ = extended_gcd(a, m)
    # An inverse modulo m only exists when gcd(a, m) == 1.
    if gcd != 1:
        raise ValueError("inverse does not exist")
    return x % m


def is_probable_prime(n, rounds=40):
    if rounds < 1:
        raise ValueError("rounds must be at least one")
    if n < 2:
        return False
    # Quick trial division against small primes filters out easy composites first.
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for prime in small_primes:
        if n == prime:
            return True
        if n % prime == 0:
            return False
    # Write n - 1 = d * 2**s with d odd.
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = mod_exp(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits):
    """Generate an odd probable prime with exactly the requested bit length."""
    if bits < 2:
        raise ValueError("prime size must be at least two bits")
    while True:
        # Set the top bit for exact bit length and the bottom bit so it is odd.
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def generate_rsa_keypair(bits=2048, e=65537):
    """Generate public/private key dictionaries with n, e and n, d fields."""
    if bits < 16:
        raise ValueError("RSA modulus size must be at least 16 bits")
    if e <= 1 or e % 2 == 0:
        raise ValueError("public exponent must be an odd integer greater than one")
    p_bits = bits // 2
    q_bits = bits - p_bits
    while True:
        p = generate_prime(p_bits)
        q = generate_prime(q_bits)
        if p == q:
            continue
        # Reject primes that are unusually close (helps avoid Fermat factorization),
        # and verify n uses the full requested bit length.
        if abs(p - q).bit_length() < max(1, min(p_bits, q_bits) // 2):
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) != 1:
            continue
        d = mod_inverse(e, phi)
        return {"n": n, "e": e}, {"n": n, "d": d}


def textbook_rsa_encrypt(m, pub):
    """Encrypt one raw integer; deliberately textbook (deterministic) RSA."""
    n, e = pub["n"], pub["e"]
    if not 0 <= m < n:
        raise ValueError("message integer must satisfy 0 <= m < n")
    return mod_exp(m, e, n)


def textbook_rsa_decrypt(c, priv):
    """Decrypt one raw integer using a private key dictionary."""
    n, d = priv["n"], priv["d"]
    if not 0 <= c < n:
        raise ValueError("ciphertext integer must satisfy 0 <= c < n")
    return mod_exp(c, d, n)


def mgf1(seed, length, hash_name="sha256"):
    """Mask generation function MGF1 from a seed, using a named hash."""
    if length < 0:
        raise ValueError("mask length must be non-negative")
    digest_size = hashlib.new(hash_name).digest_size
    if length > digest_size * (1 << 32):
        raise ValueError("mask too long")
    # Concatenate H(seed || counter) blocks until we have enough mask bytes.
    output = bytearray()
    for counter in range((length + digest_size - 1) // digest_size):
        output.extend(hashlib.new(hash_name, seed + counter.to_bytes(4, "big")).digest())
    return bytes(output[:length])


def oaep_pad(message, k, label=b""):
    """OAEP-encode bytes for an RSA modulus occupying k bytes."""
    h_len = hashlib.sha256().digest_size
    if isinstance(message, str):
        message = message.encode("utf-8")
    if not isinstance(message, bytes) or not isinstance(label, bytes):
        raise TypeError("message and label must be bytes (message may also be str)")
    if k < 2 * h_len + 2:
        raise ValueError("RSA modulus is too short for SHA-256 OAEP")
    if len(message) > k - 2 * h_len - 2:
        raise ValueError("message too long for one OAEP block")
    # Build DB = lHash || PS || 0x01 || M, then mask DB and seed with MGF1.
    l_hash = hashlib.sha256(label).digest()
    ps = b"\x00" * (k - len(message) - 2 * h_len - 2)
    db = l_hash + ps + b"\x01" + message
    seed = secrets.token_bytes(h_len)
    masked_db = bytes(a ^ b for a, b in zip(db, mgf1(seed, k - h_len - 1)))
    masked_seed = bytes(a ^ b for a, b in zip(seed, mgf1(masked_db, h_len)))
    return b"\x00" + masked_seed + masked_db


def oaep_unpad(encoded, label=b""):
    """Decode OAEP bytes; malformed or tampered encodings raise ValueError."""
    h_len = hashlib.sha256().digest_size
    if not isinstance(encoded, bytes) or not isinstance(label, bytes):
        raise TypeError("encoded message and label must be bytes")
    if len(encoded) < 2 * h_len + 2:
        raise ValueError("OAEP decoding error")
    y, masked_seed, masked_db = encoded[0], encoded[1:1 + h_len], encoded[1 + h_len:]
    # Recover seed first, then unmask DB using that seed.
    seed = bytes(a ^ b for a, b in zip(masked_seed, mgf1(masked_db, h_len)))
    db = bytes(a ^ b for a, b in zip(masked_db, mgf1(seed, len(masked_db))))
    l_hash, rest = db[:h_len], db[h_len:]
    # Validate the entire delimiter structure before returning any plaintext.
    valid = (y == 0 and hmac.compare_digest(l_hash, hashlib.sha256(label).digest()))
    delimiter = None
    for i, byte in enumerate(rest):
        if delimiter is None:
            if byte == 1:
                delimiter = i
            elif byte != 0:
                valid = False
    if delimiter is None:
        valid = False
    if not valid:
        raise ValueError("OAEP decoding error")
    return rest[delimiter + 1:]


def _key_value(key, name):
    """Accept this module's dictionaries or simple objects with key attributes."""
    try:
        return key[name]
    except (TypeError, KeyError, AttributeError):
        try:
            return getattr(key, name)
        except AttributeError as exc:
            raise TypeError("key must provide {!r}".format(name)) from exc


def _oaep_max_message_bytes(n):
    k = (n.bit_length() + 7) // 8
    return k - 2 * hashlib.sha256().digest_size - 2


def _textbook_block_bytes(n):
    """Largest byte count whose every possible block is strictly below n."""
    return max(0, (n.bit_length() - 1) // 8)


def _pack_text(text):
    """Prefix UTF-8 bytes with their 8-byte length for exact block recovery."""
    data = text.encode("utf-8")
    return len(data).to_bytes(8, "big") + data


def _unpack_text(data):
    if len(data) < 8:
        raise ValueError("invalid framed message")
    length = int.from_bytes(data[:8], "big")
    payload = data[8:]
    if length != len(payload):
        raise ValueError("invalid framed message length")
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("decrypted bytes are not valid UTF-8") from exc


def rsa_oaep_encrypt(text, pub):
    """Encrypt UTF-8 text in independent OAEP blocks; return integer list.

    The length prefix makes empty, short, and multi-block strings unambiguous.
    OAEP blocks are probabilistic; every block must fit the modulus.
    """
    if not isinstance(text, str):
        raise TypeError("text must be str")
    n, e = _key_value(pub, "n"), _key_value(pub, "e")
    block_size = _oaep_max_message_bytes(n)
    if block_size <= 8:
        raise ValueError("RSA modulus is too short for framed SHA-256 OAEP text")
    k = (n.bit_length() + 7) // 8
    framed = _pack_text(text)
    # Split framed bytes into chunks that fit inside one OAEP block.
    return [mod_exp(int.from_bytes(oaep_pad(framed[i:i + block_size], k), "big"), e, n)
            for i in range(0, len(framed), block_size)]


def rsa_oaep_decrypt(ciphertexts, priv):
    """Decrypt OAEP integer blocks returned by rsa_oaep_encrypt."""
    n, d = _key_value(priv, "n"), _key_value(priv, "d")
    if not isinstance(ciphertexts, (list, tuple)) or not ciphertexts:
        raise ValueError("ciphertexts must be a non-empty list or tuple")
    k = (n.bit_length() + 7) // 8
    chunks = []
    for c in ciphertexts:
        if not isinstance(c, int) or not 0 <= c < n:
            raise ValueError("ciphertext integer must satisfy 0 <= c < n")
        encoded = mod_exp(c, d, n).to_bytes(k, "big")
        chunks.append(oaep_unpad(encoded))
    return _unpack_text(b"".join(chunks))


def rsa_textbook_encrypt(text, pub):
    """Encrypt UTF-8 text using deterministic raw RSA blocks (educational only)."""
    if not isinstance(text, str):
        raise TypeError("text must be str")
    n, e = _key_value(pub, "n"), _key_value(pub, "e")
    size = _textbook_block_bytes(n)
    if size < 8:
        raise ValueError("modulus too small for framed textbook text blocks")
    framed = _pack_text(text)
    return [mod_exp(int.from_bytes(framed[i:i + size], "big"), e, n)
            for i in range(0, len(framed), size)]


def rsa_textbook_decrypt(ciphertexts, priv):
    """Decrypt the educational deterministic text format above."""
    n, d = _key_value(priv, "n"), _key_value(priv, "d")
    if not isinstance(ciphertexts, (list, tuple)) or not ciphertexts:
        raise ValueError("ciphertexts must be a non-empty list or tuple")
    size = _textbook_block_bytes(n)
    chunks = []
    for c in ciphertexts:
        if not isinstance(c, int) or not 0 <= c < n:
            raise ValueError("ciphertext integer must satisfy 0 <= c < n")
        m = mod_exp(c, d, n)
        # Restore leading zero bytes in every full block; only the last may be short.
        chunks.append(m.to_bytes(size, "big"))
    # Textbook blocks are restored to fixed width. Use the prefix to discard
    # zero bytes that were added only to fill the final block.
    data = b"".join(chunks)
    if len(data) < 8:
        raise ValueError("invalid framed message")
    length = int.from_bytes(data[:8], "big")
    if length > len(data) - 8:
        raise ValueError("invalid framed message length")
    return data[8:8 + length].decode("utf-8")


if __name__ == "__main__":
    # Textbook RSA is deterministic and multiplicatively homomorphic. This
    # exposes equal-message patterns, enables chosen-plaintext guessing and
    # ciphertext replay, and can permit small-exponent/low-message attacks.
    # OAEP adds randomized encoding and is the standard RSA encryption padding
    # scheme; textbook RSA below is included solely for small demonstrations.
    p, q = 61, 53
    n, phi, e = p * q, (p - 1) * (q - 1), 17
    d = mod_inverse(e, phi)
    pub, priv = {"n": n, "e": e}, {"n": n, "d": d}
    m = 65
    c = textbook_rsa_encrypt(m, pub)
    print("Textbook RSA: n={}, phi={}, e={}, d={}, m={}, c={}, recovered={}".format(
        n, phi, e, d, m, c, textbook_rsa_decrypt(c, priv)))

    # A modest demo key is much faster to generate than the default 2048-bit key.
    oaep_pub, oaep_priv = generate_rsa_keypair(bits=1024)
    message = "RSA-OAEP demo: hello, world!"
    first = rsa_oaep_encrypt(message, oaep_pub)
    second = rsa_oaep_encrypt(message, oaep_pub)
    print("OAEP ciphertexts differ:", first != second)
    print("Both recover the message:", rsa_oaep_decrypt(first, oaep_priv) == message,
          rsa_oaep_decrypt(second, oaep_priv) == message)

    long_message = ("Multi-block UTF-8 test: café 🔐. " * 100)
    blocks = rsa_oaep_encrypt(long_message, oaep_pub)
    print("Long message blocks:", len(blocks),
          "round-trip:", rsa_oaep_decrypt(blocks, oaep_priv) == long_message)
    tampered = list(first)
    tampered[0] ^= 1
    try:
        rsa_oaep_decrypt(tampered, oaep_priv)
    except ValueError as exc:
        print("Tampering rejected:", exc)
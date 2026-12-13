import hashlib
import hmac
import secrets
import math


def mod_exp(base, exp, mod):
    """Square-and-multiply computes base**exp mod mod in O(log exp) steps."""
    if mod <= 0 or exp < 0:
        raise ValueError("modulus must be positive and exponent non-negative")
    result, base = 1 % mod, base % mod
    # Square-and-multiply keeps exponentiation fast even for big RSA keys.
    while exp:
        if exp & 1:
            result = result * base % mod
        base = base * base % mod
        exp >>= 1
    return result


def extended_gcd(a, b):
    """Iterative Extended Euclidean Algorithm: return (g,x,y), ax+by=g."""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    if old_r < 0:
        return -old_r, -old_s, -old_t
    return old_r, old_s, old_t


def mod_inverse(a, m):
    """Find a^-1 mod m using Extended GCD; fail if gcd(a,m) is not one."""
    gcd, x, _ = extended_gcd(a, m)
    # Private exponent d only exists when gcd(e, phi(n)) == 1.
    if m <= 1 or gcd != 1:
        raise ValueError("modular inverse does not exist")
    return x % m


def is_probable_prime(n, rounds=40):
    """Miller-Rabin with CSPRNG witnesses, suitable for key generation."""
    if rounds < 1:
        raise ValueError("rounds must be at least one")
    if n < 2:
        return False
    # Filter small prime factors first to reject obvious composites quickly.
    for prime in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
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
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits):
    """Generate an exact-bit-length probable prime with secrets.randbits."""
    if bits < 2:
        raise ValueError("prime size must be at least two bits")
    while True:
        # Force top bit for bit size and bottom bit so the prime candidate is odd.
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def generate_signature_keypair(bits=2048, e=65537):
    """Generate RSA key dictionaries (public n/e and private n/d)."""
    if bits < 512:
        raise ValueError("RSA signature keys must be at least 512 bits for SHA-256 PSS")
    if not isinstance(e, int) or e <= 1 or e % 2 == 0:
        raise ValueError("public exponent must be an odd integer greater than one")
    p_bits = bits // 2
    q_bits = bits - p_bits
    while True:
        p, q = generate_prime(p_bits), generate_prime(q_bits)
        if p == q:
            continue
        # A large separation prevents degenerate close-prime factorization cases.
        if abs(p - q).bit_length() < min(p_bits, q_bits) // 2:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) != 1:
            continue
        return {"n": n, "e": e}, {"n": n, "d": mod_inverse(e, phi)}


def textbook_rsa_sign(m, priv):
    """Sign a raw integer m for a hand-checkable textbook RSA example only."""
    n, d = priv["n"], priv["d"]
    if not isinstance(m, int) or not 0 <= m < n:
        raise ValueError("message integer must satisfy 0 <= m < n")
    return mod_exp(m, d, n)


def textbook_rsa_verify(m, signature, pub):
    """Verify a raw textbook RSA integer; never use this for real messages."""
    try:
        n, e = pub["n"], pub["e"]
        return (isinstance(m, int) and 0 <= m < n and isinstance(signature, int)
                and 0 <= signature < n and mod_exp(signature, e, n) == m)
    except (KeyError, TypeError, ValueError):
        return False


def mgf1(seed, length):
    """MGF1 with SHA-256, as specified by PKCS #1."""
    h_len = hashlib.sha256().digest_size
    if length < 0 or length > h_len * (1 << 32):
        raise ValueError("invalid MGF1 length")
    # Expand a short seed into a longer mask using counter-based SHA-256 blocks.
    out = bytearray()
    for counter in range((length + h_len - 1) // h_len):
        out.extend(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest())
    return bytes(out[:length])


def _message_bytes(message):
    if isinstance(message, str):
        return message.encode("utf-8")
    if isinstance(message, bytes):
        return message
    raise TypeError("message must be str or bytes")


def _emsa_pss_encode(message, em_bits, salt_len=32):
    """Encode a message digest according to EMSA-PSS with SHA-256."""
    h_len = hashlib.sha256().digest_size
    em_len = (em_bits + 7) // 8
    if em_len < h_len + salt_len + 2:
        raise ValueError("RSA modulus is too small for SHA-256 PSS")
    # Hash the message first and mix in a fresh random salt so signatures are randomized.
    m_hash = hashlib.sha256(message).digest()
    salt = secrets.token_bytes(salt_len)
    h = hashlib.sha256(b"\x00" * 8 + m_hash + salt).digest()
    ps = b"\x00" * (em_len - salt_len - h_len - 2)
    db = ps + b"\x01" + salt
    masked_db = bytearray(a ^ b for a, b in zip(db, mgf1(h, em_len - h_len - 1)))
    # emBits is one bit shorter than n so the encoded integer is below n.
    unused = 8 * em_len - em_bits
    masked_db[0] &= 0xff >> unused
    return bytes(masked_db) + h + b"\xbc"


def _emsa_pss_verify(message, encoded, em_bits, salt_len=32):
    """Validate EMSA-PSS encoding, including trailer, top bits and delimiter."""
    h_len = hashlib.sha256().digest_size
    em_len = (em_bits + 7) // 8
    if em_len < h_len + salt_len + 2 or len(encoded) != em_len:
        return False
    masked_db, h, trailer = encoded[:em_len - h_len - 1], encoded[em_len - h_len - 1:-1], encoded[-1]
    if trailer != 0xbc:
        return False
    unused = 8 * em_len - em_bits
    if unused and masked_db[0] & (0xff << (8 - unused)):
        return False
    # Unmask DB using h, recover the salt, and recompute the expected PSS hash.
    db = bytearray(a ^ b for a, b in zip(masked_db, mgf1(h, em_len - h_len - 1)))
    if unused:
        db[0] &= 0xff >> unused
    ps_len = em_len - h_len - salt_len - 2
    if not hmac.compare_digest(bytes(db[:ps_len]), b"\x00" * ps_len) or db[ps_len] != 1:
        return False
    salt = bytes(db[-salt_len:]) if salt_len else b""
    expected = hashlib.sha256(b"\x00" * 8 + hashlib.sha256(message).digest() + salt).digest()
    return hmac.compare_digest(h, expected)


def sign_message(message, priv):
    """Sign UTF-8 text or bytes using randomized RSA-PSS/SHA-256."""
    data = _message_bytes(message)
    n, d = priv["n"], priv["d"]
    if not isinstance(n, int) or n <= 0 or not isinstance(d, int) or not 0 < d < n:
        raise ValueError("invalid private key")
    em_bits = n.bit_length() - 1
    encoded = _emsa_pss_encode(data, em_bits)
    representative = int.from_bytes(encoded, "big")
    if representative >= n:
        raise ValueError("PSS representative is outside RSA modulus")
    # Raise the PSS-encoded block to private exponent d mod n.
    return mod_exp(representative, d, n)


def verify_signature(message, signature, pub):
    """Return False for altered messages, signatures, keys, or malformed input."""
    try:
        data = _message_bytes(message)
        n, e = pub["n"], pub["e"]
        if (not isinstance(n, int) or n <= 0 or not isinstance(e, int) or e <= 1
                or not isinstance(signature, int) or not 0 <= signature < n):
            return False
        em_bits = n.bit_length() - 1
        em_len = (em_bits + 7) // 8
        # Raise signature to public exponent e mod n to recover the PSS block.
        representative = mod_exp(signature, e, n)
        if representative >= 1 << (8 * em_len):
            return False
        encoded = representative.to_bytes(em_len, "big")
        return _emsa_pss_verify(data, encoded, em_bits)
    except (KeyError, TypeError, ValueError, OverflowError):
        return False


if __name__ == "__main__":
    # Encryption uses the recipient's public key for confidentiality. A digital
    # signature uses the sender's private key for authentication and integrity;
    # it can support non-repudiation when key ownership and handling are sound.
    # SHA-256 first maps any message to a fixed-size digest. This is fast to sign,
    # and its pre-image/collision resistance and avalanche effect bind the
    # signature to the full message. PSS randomizes padding, unlike deterministic
    # textbook RSA, whose algebraic structure makes signatures forgeable.
    p, q = 61, 53
    n, phi, e = p * q, (p - 1) * (q - 1), 17
    d = mod_inverse(e, phi)
    pub, priv = {"n": n, "e": e}, {"n": n, "d": d}
    number, signature = 65, textbook_rsa_sign(65, priv)
    print("Textbook example:", signature, "verifies:", textbook_rsa_verify(number, signature, pub))

    # 1024 bits is used here to keep the demonstration reasonably quick. PSS
    # requires a substantially larger modulus than this tiny raw integer example.
    pss_pub, pss_priv = generate_signature_keypair(bits=1024)
    message = "This is a multi-sentence message. It demonstrates RSA-PSS."
    signed = sign_message(message, pss_priv)
    print("PSS verifies:", verify_signature(message, signed, pss_pub))
    print("Changed message rejected:", not verify_signature(message + " altered", signed, pss_pub))
    print("Changed signature rejected:", not verify_signature(message, (signed + 1) % pss_pub["n"], pss_pub))
    altered_pub = dict(pss_pub, e=pss_pub["e"] + 2)
    print("Changed public key rejected:", not verify_signature(message, signed, altered_pub))
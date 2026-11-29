"""Laboratory Work No. 5 - Public-key cryptography.

Task 2.1  RSA (n of 2048 bits)
Task 2.2  ElGamal (p of 2048 bits and generator g = 2 given in the lab)
Task 3    Diffie-Hellman key exchange -> 256-bit AES key

Usage:  py lab5.py        (all tasks)
        py lab5.py 1|2|3  (one task)
"""
import hashlib
import math
import secrets
import sys
import textwrap

# p and g from the lab description (p has 2048 bits)
P = int("""
3231700607131100730015351347782516336248805713348907517458843413926980
6834136210002792056362640164685458556357935330816928829023080573472625
2735547424612457410262025279165729728627063003252634282131457669314142
2365422094111134862999165747826803423055308634905063555771221918789033
2729569696129743856241741236237225197346402691855797767976823014625397
9330580152268587307611975324364674758554607150438968449403661304976978
1285429595865959756705128385213278446852292550456827287911372009893187
3959143374175837826000278034973198552060607533234122603254684088120031
105907484281003994966956119696956248629032338072839127039
""".replace("\n", ""))
G = 2
DEFAULT_MESSAGE = "Romanov Dana"       # m = Surname Name
E_RSA = 65537                          # public exponent

SMALL_PRIMES = [q for q in range(2, 2000)
                if all(q % r for r in range(2, int(q ** 0.5) + 1))]


# ----------------------------------------------------------- primes ---
def is_probable_prime(n, rounds=40):
    """Miller-Rabin primality test."""
    if n < 2:
        return False
    for sp in SMALL_PRIMES:
        if n % sp == 0:
            return n == sp
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits):
    """Random prime with exactly `bits` bits. The two top bits are set, so
    the product of two such primes has exactly 2*bits bits."""
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if is_probable_prime(c):
            return c


# ----------------------------------------------------------- helpers ---
def show(name, value, indent=2):
    print(f"{name}  [{value.bit_length()} bits, {len(str(value))} digits]")
    for line in textwrap.wrap(str(value), 76):
        print(" " * indent + line)


def ask_message():
    while True:
        raw = input(f"Message m = Surname Name [{DEFAULT_MESSAGE}]: ").strip()
        raw = raw or DEFAULT_MESSAGE
        bad = [c for c in raw if ord(c) > 127]
        if bad:
            print(f"  Invalid character '{bad[0]}': the message must use "
                  f"ASCII characters only (no diacritics).")
            continue
        if len(raw) > 100:
            print("  The message is too long (at most 100 characters).")
            continue
        return raw


def encode_message(text):
    """Characters -> ASCII hex -> decimal number (as required by the lab)."""
    print("Step: encode the message (character -> ASCII code -> hex)")
    hex_parts = []
    for ch in text:
        print(f"  '{ch}'  ASCII {ord(ch):3d}  hex {ord(ch):02X}")
        hex_parts.append(f"{ord(ch):02X}")
    hex_text = "".join(hex_parts)
    m = int(hex_text, 16)
    print("  hexadecimal :", hex_text)
    print("  decimal     :")
    for line in textwrap.wrap(str(m), 76):
        print("   ", line)
    return m


def decode_message(m):
    """Decimal number -> hex -> characters."""
    hex_text = format(m, "X")
    if len(hex_text) % 2:
        hex_text = "0" + hex_text
    return bytes.fromhex(hex_text).decode("ascii"), hex_text


# ------------------------------------------------------------ task 2.1 ---
def task_rsa(text):
    print("=" * 78)
    print("TASK 2.1  RSA")
    print("=" * 78)
    m = encode_message(text)

    print("\nStep 1: two random primes p and q of 1024 bits each")
    while True:
        p = random_prime(1024)
        q = random_prime(1024)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if math.gcd(E_RSA, phi) == 1:
            break
    show("p", p)
    show("q", q)

    print("\nStep 2: modulus n = p*q")
    show("n", n)
    assert n.bit_length() == 2048
    print("  n has exactly", n.bit_length(), "bits (required: at least 2048)")
    assert m < n, "the message must be smaller than n"

    print("\nStep 3: Euler function phi(n) = (p-1)(q-1)")
    show("phi(n)", phi)

    print("\nStep 4: public exponent e with 1 < e < phi(n), gcd(e, phi(n)) = 1")
    print("  e =", E_RSA, "  gcd(e, phi(n)) =", math.gcd(E_RSA, phi))

    print("\nStep 5: private exponent d = e^(-1) mod phi(n)")
    d = pow(E_RSA, -1, phi)
    show("d", d)
    print("  check: e*d mod phi(n) =", (E_RSA * d) % phi)

    print("\nPublic key  (n, e) ; private key d")
    print("\nStep 6: encryption  c = m^e mod n")
    c = pow(m, E_RSA, n)
    show("c", c)

    print("\nStep 7: decryption  m' = c^d mod n")
    m2 = pow(c, d, n)
    print("  m' == m :", m2 == m)
    plain, hex_text = decode_message(m2)
    print("  hexadecimal of m' :", hex_text)
    print("  decoded message   :", plain)
    return dict(p=p, q=q, n=n, e=E_RSA, d=d, c=c, m=m, m2=m2)


# ------------------------------------------------------------ task 2.2 ---
def task_elgamal(text):
    print("=" * 78)
    print("TASK 2.2  ElGamal")
    print("=" * 78)
    print("Given: prime p (2048 bits) and generator g =", G)
    show("p", P)
    print("  p is prime (Miller-Rabin):", is_probable_prime(P))
    m = encode_message(text)
    assert 1 <= m < P

    print("\nStep 1: private key x, random with 1 < x < p-1")
    x = secrets.randbelow(P - 3) + 2
    show("x", x)

    print("\nStep 2: public key y = g^x mod p")
    y = pow(G, x, P)
    show("y", y)
    print("Public key (p, g, y) ; private key x")

    print("\nStep 3: encryption. Random k with 1 < k < p-1, gcd(k, p-1) = 1")
    while True:
        k = secrets.randbelow(P - 3) + 2
        if math.gcd(k, P - 1) == 1:
            break
    show("k", k)
    a = pow(G, k, P)
    b = (pow(y, k, P) * m) % P
    print("  a = g^k mod p")
    show("a", a, 4)
    print("  b = y^k * m mod p")
    show("b", b, 4)
    print("Ciphertext = (a, b)")

    print("\nStep 4: decryption  m' = b * (a^x)^(-1) mod p")
    s = pow(a, x, P)
    m2 = (b * pow(s, -1, P)) % P
    print("  m' == m :", m2 == m)
    plain, hex_text = decode_message(m2)
    print("  hexadecimal of m' :", hex_text)
    print("  decoded message   :", plain)
    return dict(x=x, y=y, k=k, a=a, b=b, m=m, m2=m2)


# -------------------------------------------------------------- task 3 ---
def task_dh():
    print("=" * 78)
    print("TASK 3  Diffie-Hellman key exchange (Alisa and Bob), AES-256 key")
    print("=" * 78)
    print("Public parameters: p (2048 bits, given) and g =", G)

    print("\nStep 1: secret numbers, random with 1 < a, b < p-1")
    a = secrets.randbelow(P - 3) + 2
    b = secrets.randbelow(P - 3) + 2
    show("a (Alisa, secret)", a)
    show("b (Bob, secret)", b)

    print("\nStep 2: public values")
    A = pow(G, a, P)
    B = pow(G, b, P)
    show("A = g^a mod p (Alisa -> Bob)", A)
    show("B = g^b mod p (Bob -> Alisa)", B)

    print("\nStep 3: shared secret")
    Ka = pow(B, a, P)
    Kb = pow(A, b, P)
    show("K_Alisa = B^a mod p", Ka)
    show("K_Bob   = A^b mod p", Kb)
    print("  K_Alisa == K_Bob :", Ka == Kb)
    assert Ka == Kb

    print("\nStep 4: 256-bit AES key = SHA-256 of the shared secret K")
    print("  (K is written as 256 bytes, big-endian, before hashing)")
    key_a = hashlib.sha256(Ka.to_bytes(256, "big")).digest()
    key_b = hashlib.sha256(Kb.to_bytes(256, "big")).digest()
    print("  AES key (Alisa):", key_a.hex().upper())
    print("  AES key (Bob)  :", key_b.hex().upper())
    print("  keys equal :", key_a == key_b, " length:", len(key_a) * 8, "bits")
    return dict(a=a, b=b, A=A, B=B, K=Ka, key=key_a)


def main():
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    if which not in ("all", "1", "2", "3"):
        print("Usage: py lab5.py [1|2|3]")
        return
    text = ask_message() if which in ("all", "1", "2") else None
    if which in ("all", "1"):
        task_rsa(text)
    if which in ("all", "2"):
        task_elgamal(text)
    if which in ("all", "3"):
        task_dh()


if __name__ == "__main__":
    main()

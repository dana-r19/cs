"""Laboratory Work No. 6 - Hash functions and digital signatures.

Task 2  RSA signature   (n of at least 3072 bits)
Task 3  ElGamal signature (p of 2048 bits and g = 2 given in the lab)

Hash function: i = (k mod 24) + 1 with k = 22 (number in the group list)
gives i = 23, which is Haval224,4 in both lists of the assignment.

Usage:  py lab6.py        (both tasks)
        py lab6.py 2|3    (one task)
Needs haval.py in the same folder.
"""
import math
import secrets
import sys
import textwrap

from haval import haval_hex

K_STUDENT = 22                         # number in the group list
HASH_INDEX = (K_STUDENT % 24) + 1      # = 23 -> Haval224,4
HASH_NAME = "Haval224,4"
HASH_BITS, HASH_PASSES = 224, 4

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
E_RSA = 65537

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
    """Random prime with exactly `bits` bits (two top bits set)."""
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
        text = input("Message m (the one obtained in Lab 2): ").strip()
        if text:
            return text
        print("  The message is empty. Enter the message from Lab 2.")


def hash_message(text):
    """Haval224,4 of the UTF-8 bytes of the message -> hex and decimal."""
    print("Step: hash of the message with", HASH_NAME)
    print(f"  i = (k mod 24) + 1 = ({K_STUDENT} mod 24) + 1 = {HASH_INDEX}"
          f"  ->  {HASH_NAME}")
    print("  message bytes (UTF-8):", text.encode("utf-8").hex().upper())
    hx = haval_hex(text.encode("utf-8"), HASH_BITS, HASH_PASSES)
    h = int(hx, 16)
    print("  hash (hex)    :", hx.upper())
    print("  hash (decimal):")
    for line in textwrap.wrap(str(h), 76):
        print("   ", line)
    return h


# ------------------------------------------------------------- task 2 ---
def rsa_keys():
    while True:
        p = random_prime(1536)
        q = random_prime(1536)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(E_RSA, phi) == 1:
            return p, q, p * q, phi


def task_rsa(text):
    print("=" * 78)
    print("TASK 2  RSA digital signature")
    print("=" * 78)
    h = hash_message(text)

    print("\nStep 1: two random primes p and q of 1536 bits each")
    p, q, n, phi = rsa_keys()
    show("p", p)
    show("q", q)
    print("\nStep 2: modulus n = p*q")
    show("n", n)
    assert n.bit_length() >= 3072
    print("  n has", n.bit_length(), "bits (required: at least 3072)")
    assert h < n
    print("\nStep 3: phi(n) = (p-1)(q-1)")
    show("phi(n)", phi)
    print("\nStep 4: public exponent e, gcd(e, phi(n)) = 1")
    print("  e =", E_RSA, "  gcd =", math.gcd(E_RSA, phi))
    print("\nStep 5: private exponent d = e^(-1) mod phi(n)")
    d = pow(E_RSA, -1, phi)
    show("d", d)
    print("  check: e*d mod phi(n) =", (E_RSA * d) % phi)

    print("\nStep 6: signature  s = h^d mod n  (signed with the private key)")
    s = pow(h, d, n)
    show("s", s)

    print("\nStep 7: verification with the public key (n, e)")
    h2 = pow(s, E_RSA, n)
    print("  h' = s^e mod n")
    show("h'", h2, 4)
    print("  h' == h :", h2 == h, "  -> signature",
          "VALID" if h2 == h else "INVALID")

    print("\nStep 8: the same signature for a modified message")
    fake = text + "."
    h3 = int(haval_hex(fake.encode("utf-8"), HASH_BITS, HASH_PASSES), 16)
    print(f"  modified message: {fake!r}")
    print("  h(modified) == h' :", h3 == h2, "  -> signature",
          "VALID" if h3 == h2 else "INVALID")
    return dict(p=p, q=q, n=n, e=E_RSA, d=d, h=h, s=s, h2=h2, h3=h3)


# ------------------------------------------------------------- task 3 ---
def task_elgamal(text):
    print("=" * 78)
    print("TASK 3  ElGamal digital signature")
    print("=" * 78)
    print("Given: prime p (2048 bits) and generator g =", G)
    show("p", P)
    print("  p is prime (Miller-Rabin):", is_probable_prime(P))
    h = hash_message(text)
    assert 0 < h < P - 1

    print("\nStep 1: private key x, random with 1 < x < p-1")
    x = secrets.randbelow(P - 3) + 2
    show("x", x)
    print("\nStep 2: public key y = g^x mod p")
    y = pow(G, x, P)
    show("y", y)

    print("\nStep 3: signing. Random k with 1 < k < p-1, gcd(k, p-1) = 1")
    while True:
        k = secrets.randbelow(P - 3) + 2
        if math.gcd(k, P - 1) != 1:
            continue
        r = pow(G, k, P)
        s = ((h - x * r) * pow(k, -1, P - 1)) % (P - 1)
        if s != 0:
            break
    show("k", k)
    print("  r = g^k mod p")
    show("r", r, 4)
    print("  s = (h - x*r) * k^(-1) mod (p-1)")
    show("s", s, 4)
    print("Signature = (r, s)")

    print("\nStep 4: verification: y^r * r^s mod p  ==  g^h mod p")
    left = (pow(y, r, P) * pow(r, s, P)) % P
    right = pow(G, h, P)
    print("  0 < r < p :", 0 < r < P, "   0 <= s < p-1 :", 0 <= s < P - 1)
    show("y^r * r^s mod p", left, 4)
    show("g^h mod p", right, 4)
    print("  equal :", left == right, "  -> signature",
          "VALID" if left == right else "INVALID")

    print("\nStep 5: the same signature for a modified message")
    fake = text + "."
    h2 = int(haval_hex(fake.encode("utf-8"), HASH_BITS, HASH_PASSES), 16)
    ok = (pow(y, r, P) * pow(r, s, P)) % P == pow(G, h2, P)
    print(f"  modified message: {fake!r}")
    print("  verification ->", "VALID" if ok else "INVALID")
    return dict(x=x, y=y, k=k, r=r, s=s, h=h, ok=left == right, ok_fake=ok)


def main():
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    if which not in ("all", "2", "3"):
        print("Usage: py lab6.py [2|3]")
        return
    text = ask_message()
    if which in ("all", "2"):
        task_rsa(text)
    if which in ("all", "3"):
        task_elgamal(text)


if __name__ == "__main__":
    main()

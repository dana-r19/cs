"""Independent checks for lab5.py (primality with OpenSSL, textbook identities)."""
import math, subprocess, hashlib, secrets
import lab5

def ossl_prime(n):
    out = subprocess.run(["openssl", "prime", str(n)], capture_output=True, text=True).stdout
    return "is prime" in out and "not prime" not in out

# RSA
import io, contextlib
with contextlib.redirect_stdout(io.StringIO()):
    r = lab5.task_rsa("Romanov Dana")
    g = lab5.task_elgamal("Romanov Dana")
    d = lab5.task_dh()
assert r["n"].bit_length() == 2048 and r["n"] == r["p"] * r["q"]
assert ossl_prime(r["p"]) and ossl_prime(r["q"]), "RSA primes rejected by OpenSSL"
assert pow(r["m"], r["e"], r["n"]) == r["c"] and pow(r["c"], r["d"], r["n"]) == r["m"]
assert (r["e"] * r["d"]) % ((r["p"] - 1) * (r["q"] - 1)) == 1
# CRT check of the decryption (independent route)
dp, dq = r["d"] % (r["p"] - 1), r["d"] % (r["q"] - 1)
m1, m2 = pow(r["c"], dp, r["p"]), pow(r["c"], dq, r["q"])
h = (pow(r["q"], -1, r["p"]) * (m1 - m2)) % r["p"]
assert m2 + h * r["q"] == r["m"]
# given p
assert ossl_prime(lab5.P) and ossl_prime((lab5.P - 1) // 2)
# ElGamal
assert pow(lab5.G, g["x"], lab5.P) == g["y"] and g["m2"] == g["m"]
assert (g["b"] * pow(g["a"], lab5.P - 1 - g["x"], lab5.P)) % lab5.P == g["m"]   # a^(p-1-x) = a^(-x)
# DH
assert pow(d["B"], d["a"], lab5.P) == pow(d["A"], d["b"], lab5.P) == d["K"]
assert len(d["key"]) == 32
assert d["key"] == hashlib.sha256(d["K"].to_bytes(256, "big")).digest()
# a few repetitions with other messages / fresh keys
for msg in ["Ion Popescu", "A", "Romanov Dana"]:
    with contextlib.redirect_stdout(io.StringIO()):
        rr = lab5.task_rsa(msg); gg = lab5.task_elgamal(msg)
    assert rr["m2"] == rr["m"] and gg["m2"] == gg["m"]
print("all lab5 checks OK (primes confirmed by OpenSSL)")

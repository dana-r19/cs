"""Checks for Lab 6: HAVAL test vectors and both signature schemes."""
import io, contextlib, math
from haval import haval_hex
import lab6

# HAVAL vectors (produced by the HAVAL of the PHP hash extension)
VECTORS = [
    (224, 4, '', '3e56243275b3b81561750550e36fcd676ad2f5dd9e15f2e89e6ed78e'),
    (224, 4, 'a', '742f1dbeeaf17f74960558b44f08aa98bdc7d967e6c0ab8f799b3ac1'),
    (224, 4, 'abc', '124c43d2ba4884599d013e8c872bfea4c88b0b6bf6303974cbe04e68'),
    (224, 4, 'Romanov Dana', 'fd3da659b2015ba6bc334ea8e33c88fa40cfa495901e84a666aee514'),
    (128, 3, 'a', '0cd40739683e15f01ca5dbceef4059f1'),
    (256, 5, 'abc', '976cd6254c337969e5913b158392a2921af16fca51f5601d486e0a9de01156e7'),
]
for bits, passes, msg, expected in VECTORS:
    assert haval_hex(msg.encode(), bits, passes) == expected, (bits, passes, msg)
print("HAVAL vectors OK")

with contextlib.redirect_stdout(io.StringIO()):
    r = lab6.task_rsa("Romanov Dana")
    g = lab6.task_elgamal("Romanov Dana")
assert r["n"].bit_length() >= 3072 and r["n"] == r["p"] * r["q"]
assert r["h2"] == r["h"] and r["h3"] != r["h2"]
# RSA signature through the Chinese Remainder Theorem gives the same value
dp, dq = r["d"] % (r["p"] - 1), r["d"] % (r["q"] - 1)
s1, s2 = pow(r["h"], dp, r["p"]), pow(r["h"], dq, r["q"])
hh = (pow(r["q"], -1, r["p"]) * (s1 - s2)) % r["p"]
assert s2 + hh * r["q"] == r["s"]
assert g["ok"] and not g["ok_fake"]
assert (pow(lab6.G, g["x"], lab6.P) == g["y"])
for msg in ["A", "Ion Popescu", "Mesaj cu diacritice: ăâîșț"]:
    with contextlib.redirect_stdout(io.StringIO()):
        a = lab6.task_rsa(msg); b = lab6.task_elgamal(msg)
    assert a["h2"] == a["h"] and b["ok"] and not b["ok_fake"]
print("signature checks OK")

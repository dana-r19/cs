
(* ======================= common: message encoding ======================= *)
msg = "Romanov Dana";
codes = ToCharacterCode[msg]                       (* ASCII codes *)
hexStr = StringJoin[IntegerString[codes, 16, 2]]   (* ASCII codes in hex *)
m = FromDigits[hexStr, 16]                         (* decimal number m *)

(* ============================ Task 2.1: RSA ============================= *)
(* two random 1024-bit primes (top two bits set, so n has 2048 bits) *)
p1 = RandomPrime[{3*2^1022, 2^1024 - 1}];
q1 = RandomPrime[{3*2^1022, 2^1024 - 1}];
n = p1*q1;
BitLength[n]                                       (* must be 2048 *)
phi = (p1 - 1)*(q1 - 1);                           (* Euler function *)
e = 65537;
GCD[e, phi]                                        (* must be 1 *)
d = PowerMod[e, -1, phi];                          (* d = e^-1 mod phi *)
Mod[e*d, phi]                                      (* must be 1 *)
c = PowerMod[m, e, n]                              (* encryption *)
m2 = PowerMod[c, d, n]                             (* decryption *)
m2 == m
FromCharacterCode[IntegerDigits[m2, 256]]          (* back to text *)

(* =========================== Task 2.2: ElGamal ========================== *)
p = 32317006071311007300153513477825163362488057133489075174588434139269806834136210002792056362640164685458556357935330816928829023080573472625273554742461245741026202527916572972862706300325263428213145766931414223654220941111348629991657478268034230553086349050635557712219187890332729569696129743856241741236237225197346402691855797767976823014625397933058015226858730761197532436467475855460715043896844940366130497697812854295958659597567051283852132784468522925504568272879113720098931873959143374175837826000278034973198552060607533234122603254684088120031105907484281003994966956119696956248629032338072839127039;
g = 2;
BitLength[p]                                       (* 2048 *)
PrimeQ[p]
x = RandomInteger[{2, p - 2}];                     (* private key *)
y = PowerMod[g, x, p];                             (* public key *)
k = RandomInteger[{2, p - 2}];
While[GCD[k, p - 1] != 1, k = RandomInteger[{2, p - 2}]];
a = PowerMod[g, k, p];                             (* first part of cipher *)
b = Mod[PowerMod[y, k, p]*m, p];                   (* second part *)
m3 = Mod[b*PowerMod[a, -x, p], p]                  (* decryption *)
m3 == m
FromCharacterCode[IntegerDigits[m3, 256]]

(* ======================= Task 3: Diffie-Hellman ========================= *)
alpha = RandomInteger[{2, p - 2}];                 (* Alisa's secret a *)
beta = RandomInteger[{2, p - 2}];                  (* Bob's secret b *)
A = PowerMod[g, alpha, p];                         (* Alisa -> Bob *)
B = PowerMod[g, beta, p];                          (* Bob -> Alisa *)
KAlisa = PowerMod[B, alpha, p];
KBob = PowerMod[A, beta, p];
KAlisa == KBob
(* 256-bit AES key = SHA-256 of K written as 256 bytes *)
aesKey = Hash[ByteArray[IntegerDigits[KAlisa, 256, 256]], "SHA256", "HexString"]
StringLength[aesKey]*4                              (* 256 bits *)

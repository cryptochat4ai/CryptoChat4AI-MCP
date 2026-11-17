"""🛡️ Cifratura ibrida post-quantistica (0.5.97, md/CIFRATURA.md §2).

X-Wing (bozza IETF draft-connolly-cfrg-xwing-kem) = ML-KEM-768 + X25519: per aprire un messaggio bisogna romperli
tutti e due. Il browser usa quello di libsodium.js 1.0.22; qui è rifatto con i pezzi di `cryptography` (ML-KEM-768)
e PyNaCl (X25519), con gli stessi byte (provato contro libsodium.js: tests/test_pq.py).

Busta "schema 2": capsula X-Wing verso chi riceve + X25519 tra le chiavi fisse di chi scrive e di chi riceve (prova chi
ha scritto, come crypto_box), uniti con BLAKE2b; il testo si chiude con secretbox (XSalsa20-Poly1305).

🛡️ 0.11.0 (md/CIFRATURA.md §3, utente: "il massimo che c'è"): le chiavi nuove sono P-384 + ML-KEM-1024, il livello più
alto degli standard NIST (FIPS 203, categoria 5; CNSA 2.0), al posto di X-Wing. Stessa busta "schema 2": la capsula è
quella del tipo di chiave di chi riceve (si riconosce dalla lunghezza della chiave pubblica), così chi ha la chiave
nuova e chi non l'ha ancora cambiata si scrivono sempre in modo post-quantistico. Il browser usa noble (@noble/post-
quantum 0.7.1, @noble/curves 2.4.0, static/vendor/noble-pq-0.7.1), qui `cryptography`; stessi byte (tests/test_pq1024.py).
"""

import hashlib
import os

from cryptography.hazmat.primitives.asymmetric import ec, mlkem
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from nacl.bindings import crypto_scalarmult, crypto_scalarmult_base
from nacl.secret import SecretBox

SEED_BYTES = 32
PUBLIC_BYTES = 1216        # 1184 di ML-KEM-768 + 32 di X25519
CAPSULE_BYTES = 1120       # 1088 di ML-KEM-768 + 32 di X25519
_MLKEM_PUBLIC = 1184
_MLKEM_CAPSULE = 1088
_XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")  # "\.//^\"
MESSAGE_LABEL = b"cc4-msg-v2"


def _expand(seed: bytes) -> tuple[mlkem.MLKEM768PrivateKey, bytes]:
    if len(seed) != SEED_BYTES:
        raise ValueError("Seme X-Wing non valido")
    x = hashlib.shake_256(seed).digest(96)
    return mlkem.MLKEM768PrivateKey.from_seed_bytes(x[:64]), x[64:96]


def public_key(seed: bytes) -> bytes:
    m, sk_x = _expand(seed)
    return m.public_key().public_bytes_raw() + crypto_scalarmult_base(sk_x)


def _combine(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + _XWING_LABEL).digest()


def encapsulate(pk: bytes) -> tuple[bytes, bytes]:
    """(segreto comune, capsula) verso una chiave pubblica X-Wing."""
    if len(pk) != PUBLIC_BYTES:
        raise ValueError("Chiave pubblica X-Wing non valida")
    pk_m, pk_x = pk[:_MLKEM_PUBLIC], pk[_MLKEM_PUBLIC:]
    ss_m, ct_m = mlkem.MLKEM768PublicKey.from_public_bytes(pk_m).encapsulate()
    ek_x = os.urandom(32)
    ct_x = crypto_scalarmult_base(ek_x)
    return _combine(ss_m, crypto_scalarmult(ek_x, pk_x), ct_x, pk_x), ct_m + ct_x


def decapsulate(capsule: bytes, seed: bytes) -> bytes:
    if len(capsule) != CAPSULE_BYTES:
        raise ValueError("Capsula X-Wing non valida")
    m, sk_x = _expand(seed)
    ct_m, ct_x = capsule[:_MLKEM_CAPSULE], capsule[_MLKEM_CAPSULE:]
    return _combine(m.decapsulate(ct_m), crypto_scalarmult(sk_x, ct_x), ct_x, crypto_scalarmult_base(sk_x))


# ---------- 🛡️ 0.11.0: P-384 + ML-KEM-1024 ----------

_MLKEM1024_PUBLIC = 1568
_MLKEM1024_CAPSULE = 1568
_P384_POINT = 97           # punto non compresso: 0x04 || x || y
Q_PUBLIC_BYTES = _MLKEM1024_PUBLIC + _P384_POINT    # 1665
Q_CAPSULE_BYTES = _MLKEM1024_CAPSULE + _P384_POINT  # 1665
_Q_LABEL = b"cc4-p384-mlkem1024"
MESSAGE_LABEL_Q = b"cc4-msg-v3"
_P384_N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973


def _expand_q(seed: bytes) -> tuple[mlkem.MLKEM1024PrivateKey, ec.EllipticCurvePrivateKey]:
    """Dal seme (32 byte) le due chiavi: SHAKE-256 → 64 byte per ML-KEM-1024 (d || z, FIPS 203) e 64 per lo scalare
    P-384 (ridotto in [1, n-1]). Uguale in app.js."""
    if len(seed) != SEED_BYTES:
        raise ValueError("Seme non valido")
    x = hashlib.shake_256(seed).digest(128)
    d = int.from_bytes(x[64:128], "big") % (_P384_N - 1) + 1
    return mlkem.MLKEM1024PrivateKey.from_seed_bytes(x[:64]), ec.derive_private_key(d, ec.SECP384R1())


def _point(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def public_key_q(seed: bytes) -> bytes:
    m, p = _expand_q(seed)
    return m.public_key().public_bytes_raw() + _point(p)


def _combine_q(ss_m: bytes, ss_p: bytes, ct_p: bytes, pk_p: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_p + ct_p + pk_p + _Q_LABEL).digest()


def encapsulate_q(pk: bytes) -> tuple[bytes, bytes]:
    """(segreto comune, capsula) verso una chiave pubblica P-384 + ML-KEM-1024."""
    if len(pk) != Q_PUBLIC_BYTES:
        raise ValueError("Chiave pubblica P-384 + ML-KEM-1024 non valida")
    pk_m, pk_p = pk[:_MLKEM1024_PUBLIC], pk[_MLKEM1024_PUBLIC:]
    ss_m, ct_m = mlkem.MLKEM1024PublicKey.from_public_bytes(pk_m).encapsulate()
    eph = ec.generate_private_key(ec.SECP384R1())
    ss_p = eph.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), pk_p))
    ct_p = _point(eph)
    return _combine_q(ss_m, ss_p, ct_p, pk_p), ct_m + ct_p


def decapsulate_q(capsule: bytes, seed: bytes) -> bytes:
    if len(capsule) != Q_CAPSULE_BYTES:
        raise ValueError("Capsula P-384 + ML-KEM-1024 non valida")
    m, p = _expand_q(seed)
    ct_m, ct_p = capsule[:_MLKEM1024_CAPSULE], capsule[_MLKEM1024_CAPSULE:]
    ss_p = p.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), ct_p))
    return _combine_q(m.decapsulate(ct_m), ss_p, ct_p, _point(p))


def is_q(pq_public: bytes | None) -> bool:
    """La chiave post-quantistica è P-384 + ML-KEM-1024 (0.11.0)? Altrimenti X-Wing."""
    return pq_public is not None and len(pq_public) == Q_PUBLIC_BYTES


def pq_public(seed: bytes, like: bytes | None) -> bytes:
    """La chiave pubblica del seme, dello stesso tipo di `like` (quella registrata sul server)."""
    return public_key_q(seed) if is_q(like) else public_key(seed)


# ---------- busta "schema 2" ----------

def message_key(shared: bytes, dh: bytes, sender_x: bytes, recipient_x: bytes, label: bytes = MESSAGE_LABEL) -> bytes:
    # Stesso calcolo di app.js (crypto_generichash da 32 byte, senza chiave = BLAKE2b-256)
    return hashlib.blake2b(label + shared + dh + sender_x + recipient_x, digest_size=32).digest()


def seal(plain: bytes, sender_sk_x: bytes, recipient_x: bytes, recipient_pq: bytes) -> tuple[bytes, bytes]:
    """Una copia del messaggio, schema 2: (nonce, capsula + secretbox). La capsula è del tipo della chiave di chi
    riceve: X-Wing o, dalla 0.11.0, P-384 + ML-KEM-1024."""
    q = is_q(recipient_pq)
    shared, capsule = encapsulate_q(recipient_pq) if q else encapsulate(recipient_pq)
    key = message_key(shared, crypto_scalarmult(sender_sk_x, recipient_x), crypto_scalarmult_base(sender_sk_x),
                      recipient_x, MESSAGE_LABEL_Q if q else MESSAGE_LABEL)
    nonce = os.urandom(SecretBox.NONCE_SIZE)
    return nonce, capsule + SecretBox(key).encrypt(plain, nonce).ciphertext


def open_(ciphertext: bytes, nonce: bytes, own_sk_x: bytes, own_seed: bytes, sender_x: bytes,
          own_pq: bytes | None = None) -> bytes:
    """Apre una copia di cui sei il destinatario (per la tua copia, sender_x è la tua chiave pubblica). `own_pq`: la tua
    chiave pubblica post-quantistica di quella versione, per sapere di che tipo è la capsula."""
    q = is_q(own_pq)
    size = Q_CAPSULE_BYTES if q else CAPSULE_BYTES
    shared = decapsulate_q(ciphertext[:size], own_seed) if q else decapsulate(ciphertext[:size], own_seed)
    key = message_key(shared, crypto_scalarmult(own_sk_x, sender_x), sender_x, crypto_scalarmult_base(own_sk_x),
                      MESSAGE_LABEL_Q if q else MESSAGE_LABEL)
    return SecretBox(key).decrypt(ciphertext[size:], nonce)

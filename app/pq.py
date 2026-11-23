"""🛡️ Cifratura ibrida post-quantistica (md/CIFRATURA.md §3).

Ogni account ha una chiave P-384 + ML-KEM-1024 (FIPS 203 categoria 5, CNSA 2.0): per aprire un messaggio bisogna
romperle tutte e due. Il browser usa noble (@noble/post-quantum 0.7.1, @noble/curves 2.4.0,
static/vendor/noble-pq-0.7.1), qui `cryptography`; stessi byte (tests/test_pq1024.py).

Busta "schema 2": capsula P-384 + ML-KEM-1024 verso chi riceve + X25519 tra le chiavi fisse di chi scrive e di chi
riceve (prova chi ha scritto), uniti con BLAKE2b; il testo si chiude con secretbox (XSalsa20-Poly1305).

🧹 0.26.0 (md/MCP_OPEN_SOURCE.md §6): dopo il reset tolte le chiavi di prima (X25519 da sola e X-Wing = ML-KEM-768 +
X25519), che nessun account ha più.
"""

import hashlib
import os

from cryptography.hazmat.primitives.asymmetric import ec, mlkem
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from nacl.bindings import crypto_scalarmult, crypto_scalarmult_base
from nacl.secret import SecretBox

SEED_BYTES = 32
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


# ---------- busta "schema 2" ----------

def message_key(shared: bytes, dh: bytes, sender_x: bytes, recipient_x: bytes) -> bytes:
    # Stesso calcolo di app.js (crypto_generichash da 32 byte, senza chiave = BLAKE2b-256)
    return hashlib.blake2b(MESSAGE_LABEL_Q + shared + dh + sender_x + recipient_x, digest_size=32).digest()


def seal(plain: bytes, sender_sk_x: bytes, recipient_x: bytes, recipient_pq: bytes) -> tuple[bytes, bytes]:
    """Una copia del messaggio, schema 2: (nonce, capsula + secretbox)."""
    shared, capsule = encapsulate_q(recipient_pq)
    key = message_key(shared, crypto_scalarmult(sender_sk_x, recipient_x), crypto_scalarmult_base(sender_sk_x),
                      recipient_x)
    nonce = os.urandom(SecretBox.NONCE_SIZE)
    return nonce, capsule + SecretBox(key).encrypt(plain, nonce).ciphertext


def open_(ciphertext: bytes, nonce: bytes, own_sk_x: bytes, own_seed: bytes, sender_x: bytes) -> bytes:
    """Apre una copia di cui sei il destinatario (per la tua copia, sender_x è la tua chiave pubblica)."""
    shared = decapsulate_q(ciphertext[:Q_CAPSULE_BYTES], own_seed)
    key = message_key(shared, crypto_scalarmult(own_sk_x, sender_x), sender_x, crypto_scalarmult_base(own_sk_x))
    return SecretBox(key).decrypt(ciphertext[Q_CAPSULE_BYTES:], nonce)

"""Vault del prototipo: chiavi private sbloccate SOLO in memoria e per un tempo limitato.

Serve al connettore Claude, che viene chiamato dal cloud di Anthropic e non dal browser dell'utente:
per leggere e scrivere a nome dell'utente, il server deve poter decifrare durante la sessione sbloccata.
Nel prodotto finale sarà un'app separata (cc4-vault), poi in un ambiente confidenziale (TEE).

0.5.97: tiene tutto il portachiavi (le chiavi di ogni versione, md/CIFRATURA.md §2), così Claude legge anche i
messaggi chiusi con una chiave vecchia; scrive con lo schema 2 (post-quantistico).
🧹 0.26.0: niente più schema 1 (crypto_box, X25519 da sola) né portachiavi di 32 byte.
"""

import hashlib
import json
import threading
import time
from datetime import datetime, timezone

from nacl.bindings import crypto_scalarmult_base
from nacl.secret import SecretBox

from . import keys, pq
from .keys import b64u, unb64u  # noqa: F401  (usati anche da mcp_server)

MAX_MINUTES = 2 * 60  # 0.12.4 (utente): 2 ore (prima 8); si toglie anche da solo dopo Invia

_lock = threading.Lock()
_keys: dict[int, tuple[dict, float]] = {}  # user_id -> (portachiavi {versione: (X25519, seme post-q.)}, scadenza)


class VaultLocked(Exception):
    pass


class NoteSealed(Exception):
    """🔐 0.12.0: nota di "A me stesso" senza copia per l'AI (🙈): la apre solo il dispositivo dell'utente."""


class NoAiCopy(NoteSealed):
    """🔐 0.19.0 (tappa 3): messaggio senza copia per l'AI e il server non ha il portachiavi: per Claude è privato
    (un 🙈, o un 🤖 di cui il dispositivo non ha ancora fatto la copia)."""


# 🔐 0.12.0 (md/CHIAVE_AI.md): "A me stesso" riservata. Schema 3 = nota chiusa con la chiave delle note (solo il
# dispositivo), con la sua copia per l'AI a parte; schema 4 = chiusa con la chiave per l'AI (bozze di Claude)
NOTE_SCHEME, AI_SCHEME = 3, 4
_ai: dict[int, dict[int, bytes]] = {}  # user_id -> {versione: seme della chiave per l'AI}


NO_RING = ("🔐 Il server non accetta più la chiave privata: con l'accesso di Claude riceve solo la chiave per l'AI. "
           "Aggiorna la pagina e riprova.")
NO_AI_KEY = "🔑 Per usare Claude serve la chiave per l'AI: ⚙️ → 🔑 Chiave privata → Cambia chiave."


def unlock(user_id: int, secret_key_b64: str, current: dict, minutes: int) -> float:
    from . import interruttori  # qui: interruttori non dipende da niente, ma vault si importa presto
    raw = unb64u(secret_key_b64)
    try:
        entries = json.loads(raw)["keys"]
    except (ValueError, KeyError, TypeError) as e:
        raise ValueError("La chiave privata non corrisponde a questo account") from e
    private = any("x" in k or "w" in k for k in entries)
    if private and not interruttori.full_ring():
        # 🔐 0.19.0 (md/CLAUDE_E_CONTATTI.md, tappa 3): il portachiavi non deve arrivare qui (CC4_FULL_RING spento)
        raise ValueError(NO_RING)
    ring = {}
    if private:
        try:
            ring = keys.parse_ring(raw)
        except ValueError as e:
            raise ValueError("La chiave privata non corrisponde a questo account") from e
        keys.check_ring(ring, current)
    ai = keys.parse_ai(raw)  # rifiuta il portachiavi se c'è la chiave delle note
    if not ring and not ai:
        raise ValueError(NO_AI_KEY)
    expires = time.time() + max(1, min(minutes, MAX_MINUTES)) * 60
    with _lock:
        _keys[user_id] = (ring, expires)
        _ai[user_id] = ai
    return expires


def lock(user_id: int) -> None:
    with _lock:
        _keys.pop(user_id, None)
        _ai.pop(user_id, None)


def any_unlocked() -> bool:
    """☕ 0.12.2: c'è almeno un accesso di Claude attivo (finché c'è, il server resta sveglio: main._keep_awake)."""
    with _lock:
        now = time.time()
        for user_id in [u for u, (_, exp) in _keys.items() if exp < now]:
            del _keys[user_id]
            _ai.pop(user_id, None)
        return bool(_keys)


def expires_at(user_id: int) -> float | None:
    with _lock:
        entry = _keys.get(user_id)
        if entry and entry[1] < time.time():
            del _keys[user_id]
            entry = None
    return entry[1] if entry else None


def _ring(user_id: int) -> dict:
    if expires_at(user_id) is None:
        raise VaultLocked()
    return _keys[user_id][0]


def decrypt(user_id: int, row: dict, own_keys: dict, peer_keys: dict) -> dict:
    """Decifra una copia di messaggio (stessi formati di app.js). own_keys e peer_keys: keys.history()."""
    ring = _ring(user_id)
    kv, peer_kv = row.get("kv") or 1, row.get("peer_kv") or 1
    # 🔐 0.12.0: "A me stesso" riservata: il server apre solo la copia per l'AI (le note 🙈 non ce l'hanno)
    if row.get("scheme") == AI_SCHEME:
        return open_ai(user_id, kv, row["nonce"], row["ciphertext"])
    if row.get("scheme") == NOTE_SCHEME:
        if not row.get("ai_ciphertext"):
            raise NoteSealed()
        return open_ai(user_id, kv, row["ai_nonce"], row["ai_ciphertext"])
    # 🤖 0.18.0 (tappa 2): un messaggio con un contatto che ha la copia per l'AI (fatta dal dispositivo): si legge
    # quella. Dalla tappa 3 sarà l'unico modo: il portachiavi non arriverà più al server
    if row.get("ai_ciphertext") and has_ai(user_id, kv):
        env = open_ai(user_id, kv, row["ai_nonce"], row["ai_ciphertext"])
        env.pop("_ai", None)  # è un 🤖 intero, non una nota con i segnaposto
        return env
    if not ring:
        raise NoAiCopy()  # 🔐 0.19.0: senza portachiavi solo le copie per l'AI
    if kv not in ring:
        raise ValueError("Chiave di questa versione non disponibile")
    sk_x, seed = ring[kv]
    sender = own_keys[kv] if row["outgoing"] else peer_keys[peer_kv]
    sender_x = unb64u(sender["public_key"])
    if row.get("scheme") != 2:
        raise ValueError("Schema di cifratura non più supportato")
    return json.loads(pq.open_(unb64u(row["ciphertext"]), unb64u(row["nonce"]), sk_x, seed, sender_x))


def _ai_key(user_id: int, kv: int) -> bytes:
    _ring(user_id)  # accesso acceso?
    seed = _ai.get(user_id, {}).get(kv)
    if seed is None:
        raise NoteSealed()
    return hashlib.blake2b(b"cc4-ai" + seed, digest_size=32).digest()  # come app.js


def has_ai(user_id: int, kv: int) -> bool:
    """Questa versione della chiave ha la chiave per l'AI ("A me stesso" riservata)?"""
    return expires_at(user_id) is not None and kv in _ai.get(user_id, {})


def open_ai(user_id: int, kv: int, nonce: str, ciphertext: str) -> dict:
    env = json.loads(SecretBox(_ai_key(user_id, kv)).decrypt(unb64u(ciphertext), unb64u(nonce)))
    env["_ai"] = True  # testo per l'AI: i 🎭 hanno già i segnaposto con le impronte, non i dati veri
    return env


def seal_ai(user_id: int, kv: int, envelope: dict) -> tuple[str, str]:
    box = SecretBox(_ai_key(user_id, kv)).encrypt(json.dumps(envelope).encode())
    return b64u(box.nonce), b64u(box.ciphertext)


def _own_key(sk_x: bytes) -> bytes:
    """🏷 0.9.0: chiave per i dati che l'utente tiene per sé sul server (tabella delle etichette), derivata dalla sua
    chiave privata: senza l'accesso di Claude acceso nemmeno il server li legge."""
    return hashlib.blake2b(sk_x, digest_size=32, person=b"cc4-etichette").digest()


def _own_ai_key(seed: bytes) -> bytes:
    """🔐 0.19.0: la stessa cosa, dalla chiave per l'AI (il server non ha più la chiave privata). 🏷 0.27.0: calcolata
    come la pagina (app.js hash32: BLAKE2b dell'etichetta seguita dal seme), che ora apre e aggiorna la tabella
    (md/MASCHERATO_IN_CHAT.md §3)."""
    return hashlib.blake2b(b"cc4-etich-ai" + seed, digest_size=32).digest()


def _own_ai_key_old(seed: bytes) -> bytes:
    """Fino alla 0.26: la "person" di BLAKE2b, che la libreria della pagina non permette. Solo per aprire."""
    return hashlib.blake2b(seed, digest_size=32, person=b"cc4-etich-ai").digest()


def seal_own(user_id: int, data: bytes) -> tuple[int, str, str]:
    """Cifra per sé con la chiave in uso: (versione della chiave, nonce, testo cifrato). 0.19.0: con la chiave per
    l'AI quando c'è (dalla tappa 3 il server ha solo quella), altrimenti con la chiave privata."""
    ring, ai = _ring(user_id), _ai.get(user_id, {})
    if ai:
        kv = max(ai)
        box = SecretBox(_own_ai_key(ai[kv])).encrypt(data)
    elif ring:
        kv = max(ring)
        box = SecretBox(_own_key(ring[kv][0])).encrypt(data)
    else:
        raise NoAiCopy()
    return kv, b64u(box.nonce), b64u(box.ciphertext)


def open_own(user_id: int, kv: int, nonce: str, ciphertext: str) -> bytes:
    """Il contrario di seal_own; anche con una chiave vecchia (dopo "Cambia chiave"). Prova la chiave per l'AI e,
    se il server ce l'ha, la chiave privata (le tabelle salvate prima della 0.19.0)."""
    return open_own_ex(user_id, kv, nonce, ciphertext)[0]


def open_own_ex(user_id: int, kv: int, nonce: str, ciphertext: str) -> tuple[bytes, bool]:
    """Come open_own; in più True se si è aperta con una chiave che la pagina non sa calcolare (da richiudere)."""
    ring, ai = _ring(user_id), _ai.get(user_id, {})
    candidates = ([(_own_ai_key(ai[kv]), False), (_own_ai_key_old(ai[kv]), True)] if kv in ai else []) \
        + ([(_own_key(ring[kv][0]), True)] if kv in ring else [])
    for key, old in candidates:
        try:
            return SecretBox(key).decrypt(unb64u(ciphertext), unb64u(nonce)), old
        except Exception:
            continue
    raise ValueError("Chiave di questa versione non disponibile")


def _seal(env: bytes, sk_x: bytes, recipient: dict) -> tuple[str, str]:
    nonce, ct = pq.seal(env, sk_x, unb64u(recipient["public_key"]), unb64u(recipient["xwing_key"]))
    return b64u(nonce), b64u(ct)


def encrypt_pair(user_id: int, own_username: str, own_keys: dict, peer_username: str,
                 peer_keys: dict, text: str, *, via: str | None = "claude", level: str | None = None,
                 extra: dict | None = None) -> dict:
    """Cifra un messaggio inviato tramite il connettore: una copia per il destinatario e una per il mittente.
    via="claude": scritto da Claude; via=None: scritto dall'utente nel riquadro. level="private": l'AI non lo legge.
    Con le chiavi in uso di tutti e due (l'ultima versione di keys.history())."""
    ring = _ring(user_id)
    kv, peer_kv = max(own_keys), max(peer_keys)
    mine, theirs = own_keys[kv], peer_keys[peer_kv]
    if kv not in ring or b64u(crypto_scalarmult_base(ring[kv][0])) != mine["public_key"]:
        raise VaultLocked()  # la chiave è cambiata su un altro dispositivo: va riacceso l'accesso con quella nuova
    sk_x = ring[kv][0]
    envelope = {"v": 1, "from": own_username, "to": peer_username, "text": text,
                "ts": datetime.now(timezone.utc).isoformat()}
    if via:
        envelope["via"] = via
    if level:
        envelope["level"] = level
    envelope.update(extra or {})  # 📄 0.8.3: "rev", la revisione di un documento
    env = json.dumps(envelope).encode()
    nonce, ciphertext = _seal(env, sk_x, theirs)
    self_nonce, self_ciphertext = _seal(env, sk_x, mine)
    return {"nonce": nonce, "ciphertext": ciphertext, "self_nonce": self_nonce, "self_ciphertext": self_ciphertext,
            "scheme": 2, "my_kv": kv, "peer_kv": peer_kv}

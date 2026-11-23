"""🔑 Chiavi a versioni (md/CAMBIA_CHIAVE.md e md/CIFRATURA.md §2-§3).

Ogni account ha una chiave per versione (1, 2, 3…): X25519 (prova chi ha scritto) e P-384 + ML-KEM-1024
(post-quantistica; nel database e nelle API si chiama ancora `xwing_key`, il nome di quando era X-Wing).
"🔄 Cambia chiave" aggiunge una versione; ogni messaggio ricorda con quali versioni è stato chiuso (kv, peer_kv),
così i vecchi si aprono ancora.

Il portachiavi privato (tutte le versioni) lo tiene solo l'utente: nel browser, chiuso con la passkey (PRF). Formato,
uguale in app.js: JSON {"cc4": 2, "keys": [{"v": 1, "x": "<X25519>", "w": "<seme P-384 + ML-KEM-1024>",
"n": "<seme note>", "a": "<seme AI>"}, …]} (base64url). Al server, con l'accesso di Claude, arrivano solo i semi "a"
(con CC4_FULL_RING spento, il predefinito).

🧹 0.26.0 (md/MCP_OPEN_SOURCE.md §6): tolti il portachiavi di 32 byte (X25519 da sola) e le chiavi X-Wing.
"""

import base64
import json

from nacl.bindings import crypto_scalarmult_base

from . import pq


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ---------- chiavi pubbliche (database) ----------

def current(conn, user_id: int) -> dict:
    row = conn.execute("SELECT version, public_key, xwing_key FROM identity_keys WHERE user_id = ?",
                       (user_id,)).fetchone()
    return dict(row)


def history(conn, user_id: int) -> dict[int, dict]:
    """Tutte le versioni: {versione: {"public_key", "xwing_key"}}. L'ultima è quella in uso."""
    rows = conn.execute("SELECT version, public_key, xwing_key FROM key_history WHERE user_id = ? ORDER BY version",
                        (user_id,)).fetchall()
    return {r["version"]: {"public_key": r["public_key"], "xwing_key": r["xwing_key"]} for r in rows}


def add(conn, user_id: int, version: int, public_key: str, xwing_key: str) -> None:
    conn.execute("INSERT OR REPLACE INTO identity_keys (user_id, public_key, version, xwing_key) VALUES (?, ?, ?, ?)",
                 (user_id, public_key, version, xwing_key))
    conn.execute("INSERT INTO key_history (user_id, version, public_key, xwing_key) VALUES (?, ?, ?, ?)",
                 (user_id, version, public_key, xwing_key))


def valid_public(public_key: str, xwing_key: str | None) -> bool:
    """X25519 (32 byte) e, sempre, P-384 + ML-KEM-1024."""
    try:
        return len(unb64u(public_key)) == 32 and bool(xwing_key) and len(unb64u(xwing_key)) == pq.Q_PUBLIC_BYTES
    except ValueError:
        return False


# ---------- portachiavi privato ----------

def parse_ring(raw: bytes) -> dict[int, tuple[bytes, bytes]]:
    """{versione: (X25519 privata, seme P-384 + ML-KEM-1024)}."""
    try:
        data = json.loads(raw)
        ring = {int(k["v"]): (unb64u(k["x"]), unb64u(k["w"])) for k in data["keys"]}
    except (ValueError, KeyError, TypeError) as e:
        raise ValueError("Portachiavi non valido") from e
    if not ring or any(len(x) != 32 or len(w) != pq.SEED_BYTES for x, w in ring.values()):
        raise ValueError("Portachiavi non valido")
    return ring


def parse_ai(raw: bytes) -> dict[int, bytes]:
    """🔐 0.12.0 (md/CHIAVE_AI.md): i semi della chiave per l'AI ("a") di ogni versione. Il seme della chiave delle note
    ("n") non deve mai arrivare al server: se c'è, il portachiavi si rifiuta."""
    try:
        data = json.loads(raw)
        entries = data["keys"]
    except (ValueError, KeyError, TypeError) as e:
        raise ValueError("Portachiavi non valido") from e
    if any("n" in k for k in entries):
        raise ValueError("La chiave delle note non si dà al server")
    out = {int(k["v"]): unb64u(k["a"]) for k in entries if k.get("a")}
    if any(len(a) != 32 for a in out.values()):
        raise ValueError("Portachiavi non valido")
    return out


def check_ring(ring: dict[int, tuple[bytes, bytes]], cur: dict) -> None:
    """La versione in uso del portachiavi deve corrispondere alle chiavi pubbliche registrate sul server."""
    mine = ring.get(cur["version"])
    if (not mine or b64u(crypto_scalarmult_base(mine[0])) != cur["public_key"]
            or b64u(pq.public_key_q(mine[1])) != cur["xwing_key"]):
        raise ValueError("La chiave privata non corrisponde a questo account")

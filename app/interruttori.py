"""🔀 0.17.0 (md/CLAUDE_E_CONTATTI.md §8): interruttori per le parti che il piano spegne, senza cancellarle (scelta
dell'utente: "non sappiamo ancora come sarà il prodotto finale"). Sono variabili d'ambiente (su Fly: fly secrets set),
lette a ogni richiesta. Il blocco sta qui, sul server: la pagina nasconde solo i pulsanti.

- CC4_PHONE_MASKING: 🎭 leggero e 🎭 Standard (il testo passa dal server) dove il modello locale non gira.
  Spento (predefinito): il 🎭 si fa solo sul dispositivo, dove la prova del dispositivo è passata.
- CC4_CONTACT_MASKING (0.18.0, tappa 2): 🎭 nelle chat con i contatti (lo maschera il server, che vede il testo).
  Spento (predefinito): con i contatti solo 🤖 e 🙈; i 🎭 di prima non vanno più a Claude.

- CC4_FULL_RING (0.19.0, tappa 3): il server accetta il portachiavi intero con l'accesso di Claude (apre tutti i
  messaggi, 🙈 nel riquadro, Claude manda ai contatti dal riquadro). Spento (predefinito): riceve solo la chiave per
  l'AI e rifiuta il portachiavi; i 🙈 non li può aprire; le bozze di Claude per i contatti si inviano dall'app.

- CC4_MASKED_PDF_FILE (0.20.1): "📕 Scarica il PDF mascherato" nel menu dei PDF 🎭 di "A me stesso". Spento
  (predefinito): al suo posto "🎭 Il testo che legge Claude" (scelta dell'utente: più semplice, niente file da creare).

- CC4_DECISION_MODEL (0.21.0, md/DECISION_MODEL.md tappa 3): il secondo controllo nell'anteprima 🎭 (parole in giallo,
  semaforo, "invio lo stesso?"). Acceso (predefinito): si spegne con CC4_DECISION_MODEL=0 senza togliere il codice.

- CC4_MODEL_CACHE (0.24.0, md/VELOCITA.md §2): le finestre già lette dal modello del PC si salvano (cifrate, sul
  dispositivo) e si riusano. Acceso (predefinito): le finestre sono quelle di sempre, quindi il risultato è identico.
  Si spegne con CC4_MODEL_CACHE=0: si rilegge tutto ogni volta, come prima.

Il modello sul server si carica solo se uno dei primi due è acceso (model_needed).
"""

import os

_YES = {"1", "true", "on", "yes", "si", "sì"}


def _on(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    return default if value is None else value.strip().lower() in _YES


def phone_masking() -> bool:
    return _on("CC4_PHONE_MASKING")


def contact_masking() -> bool:
    return _on("CC4_CONTACT_MASKING")


def full_ring() -> bool:
    return _on("CC4_FULL_RING")


def masked_pdf_file() -> bool:
    return _on("CC4_MASKED_PDF_FILE")


def decision_model() -> bool:
    return _on("CC4_DECISION_MODEL", True)


def model_cache() -> bool:
    return _on("CC4_MODEL_CACHE", True)


def site() -> bool:
    """🌐 0.22.0 (md/LANDING.md): cryptochat4.ai mostra la pagina del sito invece di rimandare all'app. Spento
    (predefinito) finché l'utente non la approva: intanto la si vede su app.cryptochat4.ai/sito."""
    return _on("CC4_SITE")


def model_needed() -> bool:
    """Il modello del server serve ancora a qualcosa? (altrimenti non si carica: meno memoria)"""
    return phone_masking() or contact_masking()

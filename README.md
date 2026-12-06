<p align="center"><img src="images/logo.png" width="96" alt="CryptoChat4AI logo"></p>

<h1 align="center">CryptoChat4AI — MCP connector</h1>

<p align="center">
The open-source MCP server that lets the AI (for now Claude) work on your <b>end-to-end encrypted</b> chats.
</p>

<p align="center">
<a href="https://cryptochat4.ai"><img src="https://img.shields.io/badge/%F0%9F%9A%80%20Try%20it%20free-cryptochat4.ai-1fb6ff?style=for-the-badge" alt="Try it free on cryptochat4.ai" height="44"></a>
</p>

<p align="center">
👉 <b><a href="https://cryptochat4.ai">cryptochat4.ai</a></b>: no installation, it works in your browser · <a href="#italiano">🇮🇹 Italiano</a>
</p>

> This is the code that runs on [app.cryptochat4.ai](https://app.cryptochat4.ai) (version 1.0.1).
> It is published so that anyone can read and verify what the server does with your messages.
> It does not run on its own: see [What is not here](#what-is-not-here).

🛡️ **Hybrid Post-Quantum Encryption** (classical + post-quantum): [P-384](https://en.wikipedia.org/wiki/P-384) +
[ML-KEM-1024](https://en.wikipedia.org/wiki/ML-KEM) (NIST standards, highest level).
The level the [NSA](https://en.wikipedia.org/wiki/Commercial_National_Security_Algorithm_Suite) requires for
government systems.

🎭 **Masking for Artificial Intelligences:** local models
[Rizzo-PII](https://github.com/Rizzo-AI-Academy/rizzo-pii) + control decision model (trained with
[Rizzo-Flow](https://github.com/Rizzo-AI-Academy/rizzo-flow) as its teacher), on your device.
→ **[How we measure it](https://cryptochat4.ai/come-misuriamo?lang=en)**: numbers, method and what still gets through.

## See it in Claude

All data in these screenshots is invented.

<p align="center"><img src="images/claude-read-messages.png" width="760" alt="Claude summarizes an encrypted chat: the CryptoChat4AI panel shows the messages Claude read, with the private one closed"></p>
<p align="center"><i>Claude reads and summarizes a chat: the panel shows exactly what Claude read; 🙈 Private messages stay closed.</i></p>

<p align="center"><img src="images/claude-masked-contract.png" width="520" alt="Claude prepares a new version of a masked contract: names and personal data are labels such as [NOME_1]"></p>
<p align="center"><i>Claude prepares a complete new version of a 🎭 Masked contract: it only sees labels such as [NOME_1]; the real values come back in the app after you press Send.</i></p>

## In short

**We cannot read your messages. Only your devices, and the people you write to, open them with their private keys.**
The server stores and forwards encrypted data.

There is one exception, and you choose it: while **"Claude's access"** is on, the server opens the copies of your
🤖 Readable and 🎭 Masked messages that *your device* prepared for the AI, only to hand them to Claude. This happens
in memory only, for at most 2 hours. 🙈 Private messages have no copy for the AI: nobody but you and the people in
the chat can ever open them.

## Who can read what

| Message | You and the people in the chat | The server | The AI (Claude) |
|---|---|---|---|
| 🙈 Private | ✅ | ❌ never | ❌ never |
| 🎭 Masked | ✅ with the real data | only labels like `[NOME_1]`, only while Claude's access is on | only labels |
| 🤖 Readable | ✅ | only while Claude's access is on, in memory, to pass it to Claude | ✅ when you ask |

## How the code shows it

1. **Your private key never leaves your device.** It is created in your browser. The server keeps your public keys
   and a copy of your private key locked with your passkey, which it cannot open: the passkey secret never leaves
   the device. When you turn on Claude's access, the server accepts only a separate **AI key**:
   `vault.unlock` refuses a private keyring (`NO_RING`), and `keys.parse_ai` refuses the key of your personal notes.
2. **Claude's access is temporary and in memory only** (`vault.py`). The key is kept in a Python dictionary, never
   written to disk, for at most `MAX_MINUTES` (2 hours). It is removed when you press Send on a message Claude
   prepared (`vault.lock` in `cryptochat_confirm_send`).
3. **🙈 Private messages have no copy for the AI.** The server cannot open them (`vault.NoAiCopy`,
   `vault.NoteSealed`): Claude receives them without any text and is told not to guess.
4. **🎭 Masking happens on your device**, before the copy for the AI is made. The server receives placeholders and
   only turns them into labels such as `[NOME_1]`; the real data stay on your device.
5. **Claude cannot send anything.** `cryptochat_send_message` only prepares a draft:
   - in your own chat ("A me stesso", notes to self) it leaves only when you press Send in the panel shown in the
     chat. The one-time code travels in `_meta`, which does not reach the model, and `cryptochat_confirm_send` is
     visible only to the panel;
   - for a contact, your device signs and sends the draft from the app.
6. **A last barrier for secrets.** `segreti.py` hides what looks like a password, a key or a card number
   (`[PASSWORD?]`, `[CHIAVE?]`, `[CARTA?]`) before Claude reads.
7. **Attachments** are decrypted in memory only and never saved in clear text (`extract.py`); photos are shrunk and
   stripped of their metadata.
8. **Encryption:** hybrid Classical + Post-Quantum (`pq.py`), see [Algorithms](#algorithms).

## Algorithms

**Hybrid:** every message is closed with a classical algorithm **and** a post-quantum one. To read it, an attacker
must break both: the classical one protects today, the post-quantum one protects against the quantum computers of
tomorrow ("harvest now, decrypt later").

| What | Algorithm |
|---|---|
| Key exchange, classical | [ECDH P-384](https://en.wikipedia.org/wiki/P-384) (NIST curve, 192-bit security) |
| Key exchange, post-quantum | [ML-KEM-1024](https://en.wikipedia.org/wiki/ML-KEM) (NIST FIPS 203, category 5: the highest) |
| Proof of who wrote the message | X25519 between the sender's and the recipient's long-term keys |
| Combining the keys | BLAKE2b |
| Text of the message | XSalsa20-Poly1305 (authenticated encryption) |
| Attachments | XChaCha20-Poly1305 (secretstream, 64 KiB chunks), a new key for every file |
| Copy for the AI | XSalsa20-Poly1305 with the AI key |
| Private key on your device | locked with your passkey (WebAuthn PRF): no password |

- P-384 + ML-KEM-1024 is the combination of [CNSA 2.0](https://en.wikipedia.org/wiki/Commercial_National_Security_Algorithm_Suite),
  the suite the NSA requires for government systems.
- Libraries: on the server [cryptography](https://github.com/pyca/cryptography) and
  [PyNaCl](https://github.com/pyca/pynacl); in the browser [libsodium.js](https://github.com/jedisct1/libsodium.js)
  and [noble](https://github.com/paulmillr/noble-post-quantum). Both sides produce the same bytes (tested).
- No algorithm of our own: only published standards and widely used open-source libraries.

### Prototype switches

`interruttori.py` contains switches from earlier phases of the prototype. On app.cryptochat4.ai they are **off**:

- `CC4_FULL_RING`: the server would accept the whole private keyring (the earlier design, replaced by the AI key);
- `CC4_CONTACT_MASKING`, `CC4_PHONE_MASKING`: 🎭 masking done by the server instead of the device.

They stay in the code, in plain sight, so you can see exactly what they would change.

## What is in here

| File | What it does |
|---|---|
| `app/mcp_server.py` | the tools the AI can use: read, prepare a message (never send it), open the chat |
| `app/mcp_ui/riquadro.html` | the panel shown inside the AI chat, with the Send button |
| `app/vault.py` | Claude's access: the AI key in memory, for a limited time |
| `app/keys.py`, `app/pq.py` | public keys, keyring checks, post-quantum encryption |
| `app/segreti.py` | passwords, keys and card numbers hidden from the AI |
| `app/extract.py`, `app/pagine.py` | readable attachments, pages of 🎭 Masked PDFs |
| `app/interruttori.py` | the prototype switches |

## What is not here

- **Coming soon:** the browser code, where keys are created and messages are encrypted and decrypted. It will be
  published in a separate repository.
- The rest of the server (accounts, database, notifications, anti-abuse) and the 🎭 masking models and rules.
  What 🎭 Masking finds, what it misses and how we measure it is published here:
  [How we measure 🎭 Masking](https://cryptochat4.ai/come-misuriamo?lang=en).
- So this code does **not run on its own**: it imports modules that are not published (`db`, `auth`, `files`,
  `masking`, `push`, `i18n`, `pubblico`). References like `md/….md` in the comments point to internal design notes.
- Comments are in Italian. The texts the server gives the AI are in English: Claude answers in the user's language.
- 🎭 Masking works with texts in Italian and English (English is in testing).

## Requirements

An up-to-date browser that supports passkeys with the WebAuthn **PRF** extension: your private key is locked with
your passkey, so the passkey must provide it.

| Device | Browser | Status |
|---|---|---|
| Windows PC | Chrome, Edge (Windows Hello) | ✅ tested |
| Android | Chrome (Google Password Manager) | ✅ tested |
| Mac | Safari 18+ (macOS 15+), Chrome, Edge | 🔜 testing |
| iPhone, iPad | iOS / iPadOS 18+ | 🔜 testing |
| Firefox | recent versions | 🔜 testing |

Save the passkey in your phone's or computer's keychain (Google, Apple, Windows Hello): some password managers do
not provide PRF yet.

## Security

Found a vulnerability? Please report it privately: see [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). The names "CryptoChat4AI" and "CryptoChat4Skype" and their logos are not licensed
(Apache-2.0, section 6). Third-party libraries: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

The predecessor, [CryptoChat4Skype](https://github.com/cryptochat4ai/CryptoChat4Skype) (2006–2016), is archived as a
historic project.

Powered by **[SOFT & ARTS](https://www.softandarts.com)**.

---

<a id="italiano"></a>

## 🇮🇹 Italiano

Il server MCP open source che permette all'AI (per ora Claude) di lavorare sulle tue chat **cifrate end-to-end**.

<p align="center">
<a href="https://cryptochat4.ai"><img src="https://img.shields.io/badge/%F0%9F%9A%80%20Provalo%20gratis-cryptochat4.ai-1fb6ff?style=for-the-badge" alt="Provalo gratis su cryptochat4.ai" height="44"></a>
</p>

<p align="center">
👉 <b><a href="https://cryptochat4.ai">cryptochat4.ai</a></b>: nessuna installazione, funziona nel tuo browser
</p>

> È il codice che gira su [app.cryptochat4.ai](https://app.cryptochat4.ai) (versione 1.0.1).
> Lo pubblichiamo perché chiunque possa leggere e verificare cosa fa il server con i tuoi messaggi.
> Non si avvia da solo: vedi [Cosa non c'è](#cosa-non-cè).

🛡️ **Cifratura Ibrida Post-Quantistica** (classica + post-quantistica): [P-384](https://en.wikipedia.org/wiki/P-384) +
[ML-KEM-1024](https://it.wikipedia.org/wiki/Kyber) (standard NIST, livello massimo).
Livello richiesto dall'[NSA](https://en.wikipedia.org/wiki/Commercial_National_Security_Algorithm_Suite) per i
sistemi governativi.

🎭 **Mascheramento per Intelligenze Artificiali:** modelli locali
[Rizzo-PII](https://github.com/Rizzo-AI-Academy/rizzo-pii) + modello decisionale di controllo (addestrato con
[Rizzo-Flow](https://github.com/Rizzo-AI-Academy/rizzo-flow) come insegnante), sul tuo dispositivo.
→ **[Come lo misuriamo](https://cryptochat4.ai/come-misuriamo?lang=it)**: numeri, metodo e cosa sfugge ancora.

### Guardalo in Claude

I dati di questi screenshot sono tutti inventati (le immagini sono quelle della parte inglese).

<p align="center"><img src="images/claude-read-messages.png" width="760" alt="Claude riassume una chat cifrata: il riquadro di CryptoChat4AI mostra i messaggi letti, con quello privato chiuso"></p>
<p align="center"><i>Claude legge e riassume una chat: il riquadro mostra esattamente cosa ha letto; i 🙈 Privati restano chiusi.</i></p>

<p align="center"><img src="images/claude-masked-contract.png" width="520" alt="Claude prepara una nuova versione di un contratto mascherato: nomi e dati personali sono etichette come [NOME_1]"></p>
<p align="center"><i>Claude prepara la nuova versione completa di un contratto 🎭 Mascherato: vede solo etichette come [NOME_1]; i valori veri tornano nell'app dopo Invia.</i></p>

### In breve

**Noi non possiamo leggere i tuoi messaggi. Li aprono solo i tuoi dispositivi, e le persone a cui scrivi, con le
loro chiavi private.** Il server conserva e inoltra dati cifrati.

C'è una sola eccezione, e la scegli tu: mentre l'**"Accesso di Claude"** è acceso, il server apre le copie dei tuoi
messaggi 🤖 Leggibili e 🎭 Mascherati che *il tuo dispositivo* ha preparato per l'AI, solo per passarle a Claude.
Succede solo in memoria e al massimo per 2 ore. I messaggi 🙈 Privati non hanno una copia per l'AI: non li può
aprire nessuno, se non tu e le persone della chat.

### Chi legge cosa

| Messaggio | Tu e le persone della chat | Il server | L'AI (Claude) |
|---|---|---|---|
| 🙈 Privato | ✅ | ❌ mai | ❌ mai |
| 🎭 Mascherato | ✅ con i dati veri | solo etichette come `[NOME_1]`, solo con l'Accesso di Claude acceso | solo etichette |
| 🤖 Leggibile | ✅ | solo con l'Accesso di Claude acceso, in memoria, per passarlo a Claude | ✅ quando glielo chiedi |

### Come lo mostra il codice

1. **La chiave privata non lascia mai il tuo dispositivo.** Nasce nel browser. Il server tiene le chiavi pubbliche
   e una copia della chiave privata chiusa con la passkey, che non può aprire: il segreto della passkey non lascia
   mai il dispositivo. Quando accendi l'Accesso di Claude, il server accetta solo una **chiave per l'AI**, separata:
   `vault.unlock` rifiuta il portachiavi privato (`NO_RING`) e `keys.parse_ai` rifiuta la chiave delle tue note.
2. **L'Accesso di Claude è a tempo e solo in memoria** (`vault.py`). La chiave sta in un dizionario Python, mai su
   disco, al massimo per `MAX_MINUTES` (2 ore). Si toglie da sola quando premi Invia su un messaggio preparato da
   Claude (`vault.lock` in `cryptochat_confirm_send`).
3. **I 🙈 Privati non hanno una copia per l'AI.** Il server non li può aprire (`vault.NoAiCopy`,
   `vault.NoteSealed`): a Claude arrivano senza testo, con l'indicazione di non indovinarlo.
4. **Il 🎭 Mascheramento si fa sul tuo dispositivo**, prima della copia per l'AI. Il server riceve dei segnaposto e
   li trasforma soltanto in etichette come `[NOME_1]`: i dati veri restano sul tuo dispositivo.
5. **Claude non può inviare niente.** `cryptochat_send_message` prepara solo una bozza:
   - in "A me stesso" parte solo quando premi Invia nel riquadro che compare in chat. Il codice monouso viaggia
     in `_meta`, che non arriva al modello, e `cryptochat_confirm_send` lo vede solo il riquadro;
   - per un contatto, la bozza la firma e la invia il tuo dispositivo, dall'app.
6. **Un'ultima barriera per i segreti.** `segreti.py` nasconde quello che sembra una password, una chiave o un numero
   di carta (`[PASSWORD?]`, `[CHIAVE?]`, `[CARTA?]`) prima che Claude legga.
7. **Gli allegati** si decifrano solo in memoria e non si salvano mai in chiaro (`extract.py`); le foto vengono
   rimpicciolite e private dei metadati.
8. **Cifratura:** ibrida Classica + Post-Quantistica (`pq.py`), vedi [Algoritmi](#algoritmi).

### Algoritmi

**Ibrida:** ogni messaggio è chiuso con un algoritmo classico **e** con uno post-quantistico. Per leggerlo bisogna
romperli tutti e due: il classico protegge oggi, il post-quantistico protegge dai computer quantistici di domani
("raccogli ora, decifra dopo").

| Cosa | Algoritmo |
|---|---|
| Scambio delle chiavi, classico | [ECDH P-384](https://en.wikipedia.org/wiki/P-384) (curva NIST, sicurezza a 192 bit) |
| Scambio delle chiavi, post-quantistico | [ML-KEM-1024](https://it.wikipedia.org/wiki/Kyber) (NIST FIPS 203, categoria 5: la più alta) |
| Prova di chi ha scritto il messaggio | X25519 tra le chiavi fisse di chi scrive e di chi riceve |
| Unione delle chiavi | BLAKE2b |
| Testo del messaggio | XSalsa20-Poly1305 (cifratura autenticata) |
| Allegati | XChaCha20-Poly1305 (secretstream, pezzi da 64 KiB), una chiave nuova per ogni file |
| Copia per l'AI | XSalsa20-Poly1305 con la chiave per l'AI |
| Chiave privata sul tuo dispositivo | chiusa con la passkey (WebAuthn PRF): nessuna password |

- P-384 + ML-KEM-1024 è la combinazione di [CNSA 2.0](https://en.wikipedia.org/wiki/Commercial_National_Security_Algorithm_Suite),
  l'insieme di algoritmi che l'NSA richiede per i sistemi governativi.
- Librerie: sul server [cryptography](https://github.com/pyca/cryptography) e
  [PyNaCl](https://github.com/pyca/pynacl); nel browser [libsodium.js](https://github.com/jedisct1/libsodium.js)
  e [noble](https://github.com/paulmillr/noble-post-quantum). Le due parti producono gli stessi byte (provato).
- Nessun algoritmo fatto in casa: solo standard pubblicati e librerie open source molto diffuse.

#### Interruttori del prototipo

`interruttori.py` contiene interruttori delle fasi precedenti del prototipo. Su app.cryptochat4.ai sono **spenti**:

- `CC4_FULL_RING`: il server accetterebbe il portachiavi privato intero (il progetto di prima, sostituito dalla
  chiave per l'AI);
- `CC4_CONTACT_MASKING`, `CC4_PHONE_MASKING`: il 🎭 Mascheramento fatto dal server invece che dal dispositivo.

Restano nel codice, in vista, così si vede esattamente cosa cambierebbero.

### Cosa c'è

| File | Cosa fa |
|---|---|
| `app/mcp_server.py` | gli strumenti che l'AI può usare: leggere, preparare un messaggio (mai inviarlo), aprire la chat |
| `app/mcp_ui/riquadro.html` | il riquadro dentro la chat dell'AI, con il pulsante Invia |
| `app/vault.py` | l'Accesso di Claude: la chiave per l'AI in memoria, a tempo |
| `app/keys.py`, `app/pq.py` | chiavi pubbliche, controlli del portachiavi, cifratura post-quantistica |
| `app/segreti.py` | password, chiavi e numeri di carta nascosti all'AI |
| `app/extract.py`, `app/pagine.py` | allegati leggibili, pagine dei PDF 🎭 Mascherati |
| `app/interruttori.py` | gli interruttori del prototipo |

### Cosa non c'è

- **Prossimamente:** il codice del browser, dove nascono le chiavi e dove i messaggi si cifrano e si decifrano.
  Sarà pubblicato in un repository a parte.
- Il resto del server (account, database, notifiche, anti-abuso) e i modelli e le regole del 🎭 Mascheramento.
  Cosa trova il 🎭 Mascherato, cosa gli sfugge e come lo misuriamo lo pubblichiamo qui:
  [Come misuriamo il 🎭 Mascherato](https://cryptochat4.ai/come-misuriamo?lang=it).
- Per questo il codice **non si avvia da solo**: importa moduli non pubblicati (`db`, `auth`, `files`, `masking`,
  `push`, `i18n`, `pubblico`). I riferimenti `md/….md` nei commenti rimandano a note di progetto interne.
- I commenti sono in italiano. I testi che il server dà all'AI sono in inglese: Claude risponde nella lingua di chi
  lo usa.
- Il 🎭 Mascherato funziona con i testi in italiano e in inglese (l'inglese è in prova).

### Requisiti

Un browser aggiornato che usa le passkey con l'estensione WebAuthn **PRF**: la chiave privata si chiude con la
passkey, quindi la passkey deve saperlo fare.

| Dispositivo | Browser | Stato |
|---|---|---|
| PC Windows | Chrome, Edge (Windows Hello) | ✅ provato |
| Android | Chrome (Gestore password di Google) | ✅ provato |
| Mac | Safari 18+ (macOS 15+), Chrome, Edge | 🔜 in prova |
| iPhone, iPad | iOS / iPadOS 18+ | 🔜 in prova |
| Firefox | versioni recenti | 🔜 in prova |

Salva la passkey nel portachiavi del telefono o del computer (Google, Apple, Windows Hello): alcuni gestori di
password non danno ancora il PRF.

### Sicurezza

Hai trovato una vulnerabilità? Segnalacela in privato: vedi [SECURITY.md](SECURITY.md).

### Licenza

[Apache License 2.0](LICENSE). I nomi "CryptoChat4AI" e "CryptoChat4Skype" e i loro loghi non sono concessi in
licenza (Apache-2.0, sezione 6). Librerie di terzi: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Il predecessore, [CryptoChat4Skype](https://github.com/cryptochat4ai/CryptoChat4Skype) (2006–2016), è archiviato come
progetto storico.

Powered by **[SOFT & ARTS](https://www.softandarts.com)**.

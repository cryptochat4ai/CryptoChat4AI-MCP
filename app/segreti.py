"""🔑 0.12.13 (md/PASSWORD.md §3): cosa sembra una password, una chiave o una carta in un testo che l'AI può leggere.
Le stesse regole di static/segreti.js (il browser: bordo rosso e domanda prima dell'invio); tests/test_segreti.py
controlla che diano lo stesso risultato. Qui servono quando Claude legge: quello che sembra un segreto diventa
[PASSWORD?], [CHIAVE?] o [CARTA?] (anche nei messaggi mandati prima). Aiutano, non garantiscono: una password che
sembra una parola qualsiasi si riconosce solo con la parola spia accanto ("password: gattorosso", "psw pippo")."""
import re

# Parole spia (senza distinguere maiuscole); "pass" solo con ":" o "="
SPIA = re.compile(
    r"(?<![A-Za-z0-9_])(?:password|passwd|pwd|psw|passcode|passphrase|pin|puk|otp|cvv|cvc|token|api[ _-]?key|secret|"
    r"segreto|parola d'ordine|codice (?:di accesso|segreto|di sblocco)|chiave (?:segreta|privata|api)|seed|"
    r"frase di recupero|recovery phrase|pass)(?![A-Za-z0-9_])", re.I)
CON_SEGNO = re.compile(r"(?:[ \t]+[^\s:=]+){0,3}?[ \t]*[:=][ \t]*(\S+)")   # "password del wifi: gattorosso"
CON_SPAZIO = re.compile(r"[ \t]+(?:(?:è|e'|is)[ \t]+)?(\S+)")            # "pin 12345", "la password è Gatto23"
# 0.14.5 (utente: "psw pippo" passava): dopo la parola spia e uno spazio vale anche una parola di sole lettere,
# tranne queste parole comuni ("la password è cambiata", "password dimenticata", "pin bloccato"…)
COMUNI = frozenset((
    "a abbiamo adesso aggiornata aggiornato agli ai al alla alle allo altra altro an anche ancora and are "
    "arriva arriverà at attuale aveva basta be bloccata bloccato by cambia cambiare cambiata cambiato cambio "
    "can change changed che chi chiedere chiedi ci coi col come complessa complicata con contiene corretta "
    "corretto corta corto cui da dagli dai dal dalla dalle dallo debole deboli degli dei del della delle "
    "dello deve devi devo di digita digitare dimenticata dimenticate dimenticato dimentico diversa diverso "
    "dove e ed era errata errato expired for forgotten forte forti fra from funziona generator generatore "
    "giusta giusti giusto già gli ha hai hanno has have her his ho i il in inserire inserisci invia inviare "
    "inviata inviato is its la le lo loro lunga lungo là lì ma mai manager manca manda mandare meno mi mia "
    "mie miei mio modificata modificato must my ne negli nei nel nella nelle nello new non nostra nostro "
    "nuova nuove nuovi nuovo o od of ogni old on or ora our per perché persa perso personale più poi policy "
    "posso precedente protected protetta protette protetti protetto provvisoria provvisorio puoi può qua "
    "quando quella quello questa questo qui quindi recovery recupera recuperare recupero regole reimposta "
    "reimpostare required requisiti reset resetta resettare resta ricevuta ricevuto richiesta richiesto "
    "ricorda ricordare ricordo rimane salva salvare salvata salvato sarà sbagliata sbagliato sbloccata "
    "sbloccato sblocco scade scaduta scaduto scritta scritto scrivere scrivi se sei sembra semplice sempre "
    "serve servono should si siamo sicura sicure sicuro smarrita smarrito sono stessa stesso su sua subito "
    "sue sugli sui sul sulla sulle sullo suo suoi temporanea temporaneo that the their this ti to tra tua tue "
    "tuo tuoi uguale un una unica unico uno usa usare va vale valida valido vecchi vecchia vecchie vecchio vi "
    "viene vostra vostro was will with wrong your è"
).split())

CHIAVI = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|(?![\s\S]))"
    r"|(?<![A-Za-z0-9_-])(?:sk-(?:ant-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}"
    r"|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[abprs]-[A-Za-z0-9-]{10,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")
CARTE = re.compile(r"(?<![0-9A-Za-z])(?<![0-9][ -])(?:[0-9]{13,19}|[0-9]{4}(?:[ -][0-9]{4}){3}(?:[ -]?[0-9]{1,3})?"
                   r"|[0-9]{4}[ -][0-9]{6}[ -][0-9]{5})(?![0-9A-Za-z])(?![ -][0-9])")

LETTERA = "A-Za-zÀ-ÖØ-öø-ÿ"
TOKEN = re.compile(r"\S+")
INIZIO = "([{\"'«“‘*_`"
FINE = ")]}\"'»”’*_`.,;:"
ETICHETTA = re.compile(r"\[[A-ZÀ-Ý_]+_[0-9]+\]|\[(?:PASSWORD|CHIAVE|CARTA)\?\]|⟦|\*crypto[0-9]+\*", re.I)
FILE = re.compile(r"\.(?:docx?|xlsx?|pptx?|pdf|txt|md|csv|jpe?g|png|gif|zip|html?|js|py|json|xml|mp3|mp4|mov|wav"
                  r"|heic|webp)$", re.I)
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")


def _pulito(tok: str, at: int) -> tuple[str, int]:
    """Senza virgolette, parentesi e punteggiatura intorno; la posizione del primo carattere rimasto."""
    start, end = 0, len(tok)
    while start < end and tok[start] in INIZIO:
        start += 1
    while end > start and tok[end - 1] in FINE:
        end -= 1
    return tok[start:end], at + start


def _escluso(tok: str) -> bool:
    return (bool(ETICHETTA.search(tok)) or "://" in tok or tok.lower().startswith("www.") or tok[:1] in "@#"
            or bool(EMAIL.match(tok)) or bool(FILE.search(tok)) or set(tok) <= set("•*·x.-"))


def _forma_password(tok: str) -> bool:
    """8-64 caratteri con minuscole, maiuscole, cifre e simboli insieme."""
    if not 8 <= len(tok) <= 64:
        return False
    lower = re.search(r"[a-zß-öø-ÿ]", tok)
    upper = re.search(r"[A-ZÀ-ÖØ-Þ]", tok)
    digit = re.search(r"[0-9]", tok)
    symbol = re.search(rf"[^{LETTERA}0-9]", tok)
    return bool(lower and upper and digit and symbol)


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch) * (2 if i % 2 else 1)
        total += d - 9 if d > 9 else d
    return total % 10 == 0


def find(text: str) -> list[tuple[int, int, str]]:
    """I pezzi che sembrano segreti: (inizio, fine, tipo) con tipo PASSWORD, CHIAVE o CARTA, in ordine e senza
    sovrapposizioni."""
    spans = []
    for m in CHIAVI.finditer(text):
        spans.append((m.start(), m.end(), "CHIAVE"))
    for m in CARTE.finditer(text):
        digits = re.sub(r"[ -]", "", m.group())
        if 13 <= len(digits) <= 19 and _luhn(digits):
            spans.append((m.start(), m.end(), "CARTA"))
    for m in SPIA.finditer(text):
        line_end = text.find("\n", m.end())
        rest = text[m.end():line_end if line_end >= 0 else len(text)]
        v = CON_SEGNO.match(rest)
        need_mark = False
        if not v and m.group().lower() != "pass":
            v, need_mark = CON_SPAZIO.match(rest), True
        if not v:
            continue
        value, at = _pulito(v.group(1), m.end() + v.start(1))
        if len(value) < (4 if need_mark else 3) or _escluso(value) or SPIA.fullmatch(value):
            continue
        if need_mark and not re.search(rf"[^{LETTERA}]", value) and value.lower() in COMUNI:
            continue  # "la password è cambiata": una parola comune, non è un valore
        spans.append((at, at + len(value), "PASSWORD"))
    for m in TOKEN.finditer(text):
        tok, at = _pulito(m.group(), m.start())
        if tok and not _escluso(tok) and _forma_password(tok):
            spans.append((at, at + len(tok), "PASSWORD"))
    out = []
    for start, end, kind in sorted(spans, key=lambda s: (s[0], -s[1])):
        if out and start < out[-1][1]:
            if end > out[-1][1]:
                out[-1] = (out[-1][0], end, out[-1][2])
            continue
        out.append((start, end, kind))
    return out


def redact(text: str) -> tuple[str, int]:
    """Il testo con [PASSWORD?] / [CHIAVE?] / [CARTA?] al posto dei segreti, e quanti ne ha nascosti."""
    spans = find(text)
    for start, end, kind in reversed(spans):
        text = f"{text[:start]}[{kind}?]{text[end:]}"
    return text, len(spans)

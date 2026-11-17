"""📎 Allegati 🤖 Leggibili per l'AI (0.5.63, md/ALLEGATI.md §4 ter): testo dei documenti, foto rimpicciolite.

Tutto in memoria: il file decifrato e il testo estratto non si salvano mai.
"""

import csv
import io
import zipfile

TEXT = {".txt", ".md", ".csv", ".tsv", ".log", ".json", ".xml", ".html", ".htm", ".ini", ".yaml", ".yml"}
IMAGES = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp"}
OLD = {".doc": "Word", ".xls": "Excel", ".ppt": "PowerPoint"}
IMAGE_SIDE = 1568            # lato lungo per Claude: legge bene e pesa poche centinaia di KB
MAX_UNZIPPED = 200 * 2**20   # .docx .xlsx .pptx sono zip: niente "bombe" che si gonfiano in memoria
MAX_CHARS = 2_000_000        # testo estratto, al massimo
PART_CHARS = 30_000          # a pezzi: Claude ne legge uno per volta
# 🎭 0.7.8: documenti che si possono mandare Mascherati (l'AI legge solo il testo, con nomi e dati nascosti), e fino a
# quanti caratteri (come l'anteprima 🎭)
MASKED_DOCS = {".docx", ".pdf", ".md", ".txt"}
MASKED_MAX = 60_000


class Unreadable(Exception):
    """Il file c'è ma l'AI non lo può leggere: il messaggio dice perché, in parole semplici."""


def kind(name: str, mime: str = "") -> str:
    ext = ext_of(name)
    if ext in IMAGES or (not ext and mime.startswith("image/")):
        return "image"
    return "document"


def ext_of(name: str) -> str:
    dot = name.rfind(".")
    return name[dot:].lower() if dot > 0 else ""


def _zip_ok(data: bytes) -> None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            if sum(i.file_size for i in z.infolist()) > MAX_UNZIPPED:
                raise Unreadable("il documento è troppo grande da aprire")
    except zipfile.BadZipFile:
        raise Unreadable("il file è rovinato o non è del tipo che dice il nome")


def _pdf(data: bytes) -> str:
    from pypdf import PdfReader
    from pypdf.errors import PdfReadError
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted and not reader.decrypt(""):
            raise Unreadable("il PDF è protetto da password")
        pages = [(p.extract_text() or "").strip() for p in reader.pages]
    except PdfReadError:
        raise Unreadable("il PDF è rovinato")
    if not any(ch.isalnum() for page in pages for ch in page):
        raise Unreadable("il PDF non contiene testo: è una scansione (foto di pagine). Per ora non so leggerla")
    return "\n\n".join(f"--- pagina {i} di {len(pages)} ---\n{page}" for i, page in enumerate(pages, 1))


def _docx(data: bytes) -> str:
    import docx
    _zip_ok(data)
    d = docx.Document(io.BytesIO(data))
    parts = [p.text for p in d.paragraphs]
    for t, table in enumerate(d.tables, 1):
        parts.append(f"--- tabella {t} ---")
        parts.extend(" | ".join(c.text.strip() for c in row.cells) for row in table.rows)
    return "\n".join(parts)


def _xlsx(data: bytes) -> str:
    import openpyxl
    _zip_ok(data)
    wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    parts = []
    for ws in wb.worksheets:
        parts.append(f"--- foglio {ws.title} ---")
        out = io.StringIO()
        writer = csv.writer(out, delimiter="\t", lineterminator="\n")
        for row in ws.iter_rows(values_only=True):
            if any(v is not None for v in row):
                writer.writerow(["" if v is None else v for v in row])
            if out.tell() > MAX_CHARS:
                break
        parts.append(out.getvalue())
    wb.close()
    return "\n".join(parts)


def _pptx(data: bytes) -> str:
    from pptx import Presentation
    _zip_ok(data)
    deck = Presentation(io.BytesIO(data))
    parts = []
    for i, slide in enumerate(deck.slides, 1):
        parts.append(f"--- diapositiva {i} ---")
        for shape in slide.shapes:
            if shape.has_text_frame:
                parts.append(shape.text_frame.text)
    return "\n".join(parts)


def _plain(data: bytes) -> str:
    for enc in ("utf-8-sig", "cp1252"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def text_of(name: str, data: bytes) -> str:
    """Testo del documento, oppure Unreadable con il motivo."""
    ext = ext_of(name)
    if ext in OLD:
        raise Unreadable(f"è nel vecchio formato {OLD[ext]} ({ext}): per farlo leggere all'AI salvalo come {ext}x")
    readers = {".pdf": _pdf, ".docx": _docx, ".xlsx": _xlsx, ".pptx": _pptx}
    if ext in readers:
        text = readers[ext](data)
    elif ext in TEXT:
        text = _plain(data)
    else:
        raise Unreadable(f"per ora l'AI legge PDF, Word (.docx), Excel (.xlsx), PowerPoint (.pptx), testo e foto: "
                         f"{ext or 'questo tipo di file'} no")
    text = text.strip()
    if not text:
        raise Unreadable("il documento è vuoto")
    return text[:MAX_CHARS]


def parts(text: str) -> list[str]:
    """A pezzi da ~30.000 caratteri, tagliando a fine riga quando si può."""
    out = []
    while text:
        if len(text) <= PART_CHARS:
            out.append(text)
            break
        cut = text.rfind("\n", PART_CHARS // 2, PART_CHARS)
        cut = cut if cut > 0 else PART_CHARS
        out.append(text[:cut])
        text = text[cut:].lstrip("\n")
    return out


def image_for_ai(data: bytes) -> bytes:
    """Foto per l'AI: girata per il verso giusto, lato lungo 1568 px, JPEG senza dati EXIF (niente posizione GPS,
    modello del telefono o data)."""
    import warnings
    from PIL import Image, ImageOps
    with warnings.catch_warnings():
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        try:
            img = Image.open(io.BytesIO(data))
            img = ImageOps.exif_transpose(img)
            img.thumbnail((IMAGE_SIDE, IMAGE_SIDE))
            if img.mode not in ("RGB", "L"):
                background = Image.new("RGB", img.size, "white")
                rgba = img.convert("RGBA")
                background.paste(rgba, mask=rgba.getchannel("A"))
                img = background
            out = io.BytesIO()
            img.save(out, "JPEG", quality=85)  # salvata da capo: dei dati EXIF non resta nulla
        except (Image.DecompressionBombWarning, Image.DecompressionBombError):
            raise Unreadable("l'immagine è troppo grande")
        except OSError:
            raise Unreadable("non riesco ad aprire questa immagine (formato non supportato o file rovinato)")
    return out.getvalue()

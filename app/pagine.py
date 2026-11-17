"""🎭 0.16.0 (md/PDF_MASCHERATO.md, tappa 2): le pagine di un PDF 🎭 di "A me stesso", fatte dal dispositivo.

Il dispositivo manda (nella copia per l'AI) ogni pagina come JPEG con i dati già coperti da rettangoli neri, più
l'elenco dei rettangoli con il segnaposto ⟦TIPO|impronta⟧ (o [PASSWORD?], [IMMAGINE]). Qui si scrive dentro ogni
rettangolo la sua etichetta ([NOME_1]), la stessa del testo: le etichette le numera solo il server. Sotto i
rettangoli non c'è niente da scoprire: la pagina è un'immagine fatta sul dispositivo."""
import base64
import binascii
import io
from functools import lru_cache

from PIL import Image, ImageDraw, ImageFont

MAX_PAGES = 20
MAX_IMAGE = 3 * 1024 * 1024    # byte di una pagina JPEG
MAX_PIXELS = 4_000_000
MAX_BOXES = 3000
PER_PART = 4                   # pagine per chiamata di Claude (circa 1.500 token l'una)


class BadPages(Exception):
    pass


def valid(pages) -> list[dict] | None:
    """Le pagine della copia per l'AI, controllate (vengono dal dispositivo dell'utente, ma meglio non fidarsi della
    forma); None se non ci sono o non hanno la forma giusta."""
    if not isinstance(pages, list) or not 0 < len(pages) <= MAX_PAGES:
        return None
    out = []
    for p in pages:
        if not isinstance(p, dict) or not isinstance(p.get("img"), str) or len(p["img"]) > MAX_IMAGE * 4 // 3 + 4:
            return None
        boxes = p.get("boxes", [])
        if not isinstance(boxes, list) or len(boxes) > MAX_BOXES:
            return None
        clean = []
        for b in boxes:
            if (not isinstance(b, list) or len(b) != 5 or not all(isinstance(v, (int, float)) for v in b[:4])
                    or not isinstance(b[4], str) or len(b[4]) > 80 or "\n" in b[4]):
                return None
            clean.append([int(b[0]), int(b[1]), int(b[2]), int(b[3]), b[4]])
        out.append({"img": p["img"], "boxes": clean})
    return out


@lru_cache(maxsize=32)
def _font(size: int):
    return ImageFont.load_default(size=size)


def draw(img_b64: str, boxes: list[list], labels: list[str]) -> bytes:
    """La pagina con le etichette scritte nei rettangoli (stessa regola di drawLabel in pdf-mascherato.js: più
    piccola se non ci sta, altrimenti il rettangolo si allarga). Restituisce il JPEG."""
    try:
        data = base64.b64decode(img_b64, validate=True)
        im = Image.open(io.BytesIO(data))
        if im.format != "JPEG" or im.width * im.height > MAX_PIXELS:
            raise BadPages("pagina non valida")
        im = im.convert("RGB")
    except (binascii.Error, OSError, Image.DecompressionBombError) as e:
        raise BadPages("pagina non valida") from e
    pen = ImageDraw.Draw(im)
    for (x, y, w, h, _), label in zip(boxes, labels):
        size = max(8, min(28, round(h * 0.75)))
        while pen.textlength(label, font=_font(size)) > w - 4 and size > 8:
            size -= 1
        width = pen.textlength(label, font=_font(size))
        if width > w - 4:
            w = int(width + 6)
        pen.rectangle([x, y, x + w - 1, y + h - 1], fill="black")
        pen.text((x + w / 2, y + h / 2), label, fill="white", font=_font(size), anchor="mm")
    out = io.BytesIO()
    im.save(out, "JPEG", quality=80)
    return out.getvalue()

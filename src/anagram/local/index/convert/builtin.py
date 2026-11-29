"""Built-in converters: `basic`, `markitdown`, `indra`, and the `datalab` stub."""

from __future__ import annotations

import importlib
import importlib.metadata
import importlib.util
import io
import logging
import math
import os
import posixpath
import re
import sys
import threading
import zipfile
import zlib
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import ClassVar
from xml.etree import ElementTree as ET

from anagram.local.index import extract
from anagram.local.index.convert.base import CHEAP, HEAVY, REMOTE, Blob, ConversionError, Converter
from anagram.local.index.convert.document import (
    Block,
    Document,
    Span,
    blocks_from_markdown,
    content_anchors,
    norm_text,
)
from anagram.local.index.media import DOCX, EPUB, PPTX, XLSX

log = logging.getLogger("anagram.local.index")

PDF = "application/pdf"
INDRA_MAX_BYTES = 64 * 1024 * 1024
INDRA_MAX_PAGES = 200
INDRA_MAX_PIXELS = 40_000_000
INDRA_PDF_DPI = 150.0
_INDRA_REPO_CACHE_DIR = "models--datalab-to--indra-ocr"
_INDRA_LABEL_MAP: dict[str, tuple[str, int]] = {
    "title": ("heading", 1),
    "section_header": ("heading", 2),
    "section-header": ("heading", 2),
    "heading": ("heading", 2),
    "header": ("heading", 2),
    "table": ("table", 0),
    "code": ("code", 0),
    "figure": ("figure", 0),
    "picture": ("figure", 0),
    "caption": ("caption", 0),
    "image": ("image", 0),
}
_NS_A = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
_NS_P = "{http://schemas.openxmlformats.org/presentationml/2006/main}"
_NS_R = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
_NS_REL = "{http://schemas.openxmlformats.org/package/2006/relationships}"
_NS_DC = "{http://purl.org/dc/elements/1.1/}"
_PPTX_RASTER_EXT = frozenset({".png", ".jpg", ".jpeg", ".webp", ".tif", ".tiff"})
_PPTX_SLIDE_RE = re.compile(r"ppt/slides/slide(\d+)\.xml$")


class BasicConverter(Converter):
    """Today's standard-library extractors (`anagram.local.index.extract`). It keeps
    quoted email text apart. It reads simple PDFs only."""

    name = "basic"
    version = "1"
    cost = CHEAP
    accepts = extract.EXTRACTED_TYPES | {"message/rfc822"}

    def convert(self, blob: Blob) -> Document:
        mt = blob.media_type
        limit = extract.MAX_TEXT_BYTES if mt.startswith("text/") else 4 * extract.MAX_TEXT_BYTES
        if len(blob.data) > limit:
            raise ConversionError(f"too large for the basic converter ({len(blob.data)} bytes)")
        own = blob.extra.get("own")
        own = own if isinstance(own, bool) else None
        ex = extract.extract_bytes(blob.data, blob.name, mt, blob.owner_emails, own)
        return Document.from_extracted(ex, self.name, self.version_id())


class MarkItDownConverter(Converter):
    """Microsoft markitdown (MIT licence), on this computer. The default for
    PDF, Word, PowerPoint, Excel, HTML, and EPUB. Plug-ins of markitdown are
    off, and it gets bytes only (never a URL), so it does not use the network."""

    name = "markitdown"
    version = "1"
    cost = HEAVY
    accepts = frozenset({PDF, DOCX, PPTX, XLSX, EPUB, "text/html"})
    _md = None

    def available(self) -> bool:
        try:
            import markitdown  # noqa: F401
        except ImportError:
            return False
        return True

    def version_id(self) -> str:
        import markitdown

        return f"{markitdown.__version__}+anagram.{self.version}"

    def _engine(self):
        if MarkItDownConverter._md is None:
            from markitdown import MarkItDown

            MarkItDownConverter._md = MarkItDown(enable_plugins=False)
        return MarkItDownConverter._md

    def convert(self, blob: Blob) -> Document:
        from markitdown import StreamInfo

        ext = {
            PDF: ".pdf",
            DOCX: ".docx",
            PPTX: ".pptx",
            XLSX: ".xlsx",
            EPUB: ".epub",
            "text/html": ".html",
        }[blob.media_type]
        info = StreamInfo(mimetype=blob.media_type, extension=ext, filename=blob.name)
        try:
            res = self._engine().convert_stream(io.BytesIO(blob.data), stream_info=info)
        except Exception as exc:  # markitdown raises many types
            raise ConversionError(f"markitdown: {type(exc).__name__}: {exc}") from exc
        md = (res.markdown or "").replace("\r\n", "\n")
        title = res.title
        if not title:
            for line in md.splitlines():
                s = line.strip().lstrip("#").strip()
                if s and not s.startswith("<!--"):
                    title = s[:200]
                    break
        kind = {
            PDF: "pdf",
            DOCX: "document",
            PPTX: "slides",
            XLSX: "table",
            EPUB: "book",
            "text/html": "web",
        }[blob.media_type]
        return Document(
            markdown=md,
            title=title,
            blocks=blocks_from_markdown(md),
            meta={},
            converter=self.name,
            converter_version=self.version_id(),
            kind=kind,
            prose=blob.media_type != XLSX,
            note=None if md.strip() else "markitdown: no text",
        )


def _hf_offline() -> bool:
    val = os.environ.get("HF_HUB_OFFLINE", "").strip().lower()
    return val in ("1", "true", "yes")


def _hf_cache_roots() -> list[Path]:
    roots: list[Path] = []
    for env in ("HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE"):
        raw = os.environ.get(env)
        if raw:
            roots.append(Path(raw))
    hf_home = os.environ.get("HF_HOME")
    if hf_home:
        roots.append(Path(hf_home) / "hub")
    roots.append(Path.home() / ".cache" / "huggingface" / "hub")
    return roots


def _indra_weights_cached() -> bool:
    for root in _hf_cache_roots():
        snapshots = root / _INDRA_REPO_CACHE_DIR / "snapshots"
        try:
            if snapshots.is_dir() and any(snapshots.iterdir()):
                return True
        except OSError:
            continue
    return False


def _scale_bbox(raw: object, scale: float) -> tuple[float, float, float, float] | None:
    if not isinstance(raw, list | tuple) or len(raw) != 4:
        return None
    inv = 1.0 / scale if scale > 0 else 1.0
    coords: list[float] = []
    for v in raw:
        try:
            f = float(v) * inv
        except (TypeError, ValueError):
            return None
        if not math.isfinite(f):
            return None
        coords.append(round(f, 2))
    return (coords[0], coords[1], coords[2], coords[3])


def _extract_raw_blocks(page: object) -> list[dict]:
    blocks = getattr(page, "blocks", None)
    if not isinstance(blocks, list):
        return []
    out: list[dict] = []
    for b in blocks:
        if isinstance(b, dict):
            label = str(b.get("label") or b.get("kind") or "para").strip().lower()
            text = str(b.get("markdown") or b.get("text") or "").strip()
            bbox = b.get("bbox") if b.get("bbox") is not None else b.get("box")
        else:
            label = str(getattr(b, "label", None) or getattr(b, "kind", "para")).strip().lower()
            text = str(getattr(b, "markdown", None) or getattr(b, "text", "") or "").strip()
            bbox = getattr(b, "bbox", None)
            if bbox is None:
                bbox = getattr(b, "box", None)
        if text:
            out.append({"label": label, "text": text, "bbox": bbox})
    return out


def _page_markdown_text(page: object) -> str:
    if isinstance(page, str):
        return page.replace("\r\n", "\n")
    md = getattr(page, "markdown", None)
    if isinstance(md, str) and md.strip():
        return md.replace("\r\n", "\n")
    txt = getattr(page, "text", None)
    if isinstance(txt, str):
        return txt.replace("\r\n", "\n")
    return ""


def _render_block_md(kind: str, level: int, text: str) -> str:
    if kind == "heading":
        stripped = text.lstrip("#").strip()
        return f"{'#' * max(1, min(6, level or 2))} {stripped}"
    if kind == "code" and not text.startswith("```"):
        return f"```\n{text}\n```"
    return text


def _build_structured_document(
    pages: list[tuple[int, float, list[dict]]],
    *,
    kind: str,
    converter_name: str,
    converter_version: str,
    meta: dict,
) -> Document:
    """Assemble `Document` with `page` containers, `Span(page=..., bbox=..., lines=...)`,
    and content-based anchors."""
    md_pages: list[str] = []
    drafts: list[tuple[str, str, int, int | None, Span]] = []
    children: dict[int, list[tuple[str, str]]] = {}
    line_no = 1

    for pno, scale, raw_blocks in pages:
        page_idx = len(drafts)
        page_start = line_no
        drafts.append(("page", "", 0, None, Span(page=pno, lines=(page_start, page_start))))
        page_chunks: list[str] = []
        for rb in raw_blocks:
            bkind, level = _INDRA_LABEL_MAP.get(rb["label"], ("para", 0))
            clean_text = rb["text"].lstrip("#").strip() if bkind == "heading" else rb["text"]
            rendered = _render_block_md(bkind, level, clean_text)
            if page_chunks:
                line_no += 1  # blank separator line between blocks
            start_line = line_no
            end_line = start_line + rendered.count("\n")
            line_no = end_line + 1
            bbox = _scale_bbox(rb["bbox"], scale)
            span = Span(page=pno, bbox=bbox, lines=(start_line, end_line))
            drafts.append((bkind, clean_text, level, page_idx, span))
            children.setdefault(page_idx, []).append((bkind, clean_text))
            page_chunks.append(rendered)
        page_end = max(page_start, line_no - 1)
        drafts[page_idx] = ("page", "", 0, None, Span(page=pno, lines=(page_start, page_end)))
        md_pages.append("\n\n".join(page_chunks))

    markdown = "\f\n".join(md_pages)
    anchors = content_anchors(
        [
            (
                dkind,
                "\n".join(f"{ck}:{norm_text(ct)}" for ck, ct in children.get(i, []))
                if dkind == "page"
                else dtext,
            )
            for i, (dkind, dtext, _lvl, _par, _sp) in enumerate(drafts)
        ]
    )
    blocks = [
        Block(
            kind=dkind,
            text=dtext,
            anchor=anchors[i],
            level=dlvl,
            parent=anchors[dpar] if dpar is not None else None,
            span=dspan,
        )
        for i, (dkind, dtext, dlvl, dpar, dspan) in enumerate(drafts)
    ]
    title = _first_markdown_title(markdown)
    return Document(
        markdown=markdown,
        title=title,
        blocks=blocks,
        meta=meta,
        converter=converter_name,
        converter_version=converter_version,
        kind=kind,
        prose=True,
        note=None if markdown.strip() else "indra: no text",
    )


def _first_markdown_title(md: str) -> str | None:
    for line in md.splitlines():
        s = line.strip().lstrip("#").strip()
        if s and not s.startswith("<!--"):
            return s[:200]
    return None


def _ensure_page_spans(blocks: list[Block], page: int = 1) -> list[Block]:
    out: list[Block] = []
    for b in blocks:
        sp = b.span
        if sp is None:
            new_span = Span(page=page)
        elif sp.page is None:
            new_span = Span(
                page=page,
                bbox=sp.bbox,
                slide=sp.slide,
                shape=sp.shape,
                sheet=sp.sheet,
                cells=sp.cells,
                message=sp.message,
                part=sp.part,
                lines=sp.lines,
            )
        else:
            new_span = sp
        out.append(Block(b.kind, b.text, b.anchor, b.level, b.parent, new_span, dict(b.attrs)))
    return out


class _ZipBudget:
    """Bounded in-memory reader for OOXML ZIP parts sharing one byte budget."""

    def __init__(self, zf: zipfile.ZipFile) -> None:
        self.zf = zf
        self.remaining = extract.MAX_ZIP_TOTAL

    def read(self, name: str, *, strict: bool = False) -> bytes | None:
        try:
            info = self.zf.getinfo(name)
        except KeyError:
            return None
        cap = min(extract.MAX_ZIP_PART, self.remaining)
        if cap <= 0 or info.file_size > cap:
            if strict:
                raise ConversionError(f"indra: pptx part {name} exceeds zip size limit")
            return None
        try:
            with self.zf.open(info) as fh:
                raw = fh.read(cap + 1)
        except (zipfile.BadZipFile, zlib.error, OSError) as exc:
            if strict:
                raise ConversionError(f"indra: corrupt pptx part {name}") from exc
            return None
        if len(raw) > cap:
            if strict:
                raise ConversionError(f"indra: pptx part {name} exceeds zip size limit")
            return None
        self.remaining -= len(raw)
        return raw


def _resolve_rel_target(base_dir: str, target: str) -> str | None:
    if not target or "\\" in target:
        return None
    joined = target.lstrip("/") if target.startswith("/") else posixpath.join(base_dir, target)
    norm = posixpath.normpath(joined)
    if norm in (".", "..") or norm.startswith("../") or "/../" in norm:
        return None
    return norm


def _parse_rels(raw: bytes | None) -> dict[str, str]:
    """Return `{rId: raw_target}` for non-external OOXML relationships."""
    if not raw:
        return {}
    try:
        root = ET.fromstring(raw)  # noqa: S314 - local user archive, ElementTree disables DTDs
    except ET.ParseError as exc:
        raise ConversionError("indra: invalid pptx relationships XML") from exc
    out: dict[str, str] = {}
    for rel in root.iter(f"{_NS_REL}Relationship"):
        if (rel.get("TargetMode") or "").strip().lower() == "external":
            continue
        rid = rel.get("Id")
        target = rel.get("Target")
        if rid and target:
            out[rid] = target
    return out


def _pptx_slide_paths(budget: _ZipBudget) -> list[str]:
    """Resolve slide XML paths in presentation order, falling back to numeric order."""
    names = set(budget.zf.namelist())
    pres_raw = budget.read("ppt/presentation.xml", strict=True)
    rels_raw = budget.read("ppt/_rels/presentation.xml.rels", strict=True)
    if pres_raw and rels_raw:
        rels = _parse_rels(rels_raw)
        try:
            root = ET.fromstring(pres_raw)  # noqa: S314
        except ET.ParseError as exc:
            raise ConversionError("indra: invalid ppt/presentation.xml") from exc
        ordered: list[str] = []
        for sld in root.iter(f"{_NS_P}sldId"):
            rid = sld.get(f"{_NS_R}id")
            if not rid or rid not in rels:
                continue
            resolved = _resolve_rel_target("ppt", rels[rid])
            if resolved and resolved.startswith("ppt/slides/") and resolved in names:
                ordered.append(resolved)
        if ordered:
            return ordered
    numbered: list[tuple[int, str]] = []
    for name in names:
        m = _PPTX_SLIDE_RE.fullmatch(name)
        if m:
            numbered.append((int(m.group(1)), name))
    return [path for _, path in sorted(numbered)]


def _pptx_core_title(budget: _ZipBudget) -> str | None:
    raw = budget.read("docProps/core.xml", strict=False)
    if not raw:
        return None
    try:
        el = ET.fromstring(raw).find(f"{_NS_DC}title")  # noqa: S314
    except ET.ParseError:
        return None
    return el.text.strip() if el is not None and el.text else None


def _pptx_slide_text(root: ET.Element) -> list[str]:
    """Extract text shapes and tables from one slide XML element."""
    chunks: list[str] = []
    shapes: list[list[str]] = []
    for sp in root.iter(f"{_NS_P}sp"):
        paras = [
            "".join(r.text or "" for r in p.iter(f"{_NS_A}t")).strip() for p in sp.iter(f"{_NS_A}p")
        ]
        paras = [p for p in paras if p]
        if paras:
            shapes.append(paras)
    if shapes:
        chunks.append(f"# {' '.join(shapes[0])}")
        for paras in shapes[1:]:
            chunks.extend(paras)
    for tbl in root.iter(f"{_NS_A}tbl"):
        rows: list[str] = []
        for tr in tbl.iter(f"{_NS_A}tr"):
            cells = [
                " ".join(
                    "".join(r.text or "" for r in p.iter(f"{_NS_A}t")).strip()
                    for p in tc.iter(f"{_NS_A}p")
                ).strip()
                for tc in tr.iter(f"{_NS_A}tc")
            ]
            if any(cells):
                rows.append("| " + " | ".join(cells) + " |")
        if rows:
            chunks.append("\n".join(rows))
    return chunks


def _pptx_slide_media(budget: _ZipBudget, slide_path: str, root: ET.Element) -> list[str]:
    """Return validated raster `ppt/media/*` paths referenced on one slide."""
    embed_ids = [rid for blip in root.iter(f"{_NS_A}blip") if (rid := blip.get(f"{_NS_R}embed"))]
    if not embed_ids:
        return []
    slide_dir = posixpath.dirname(slide_path)
    rels_path = posixpath.join(slide_dir, "_rels", posixpath.basename(slide_path) + ".rels")
    rel_map = _parse_rels(budget.read(rels_path, strict=True))
    media: list[str] = []
    for rid in embed_ids:
        raw_target = rel_map.get(rid)
        if raw_target is None:
            continue
        resolved = _resolve_rel_target(slide_dir, raw_target)
        if resolved is None or not resolved.startswith("ppt/media/") or resolved == "ppt/media/":
            raise ConversionError(f"indra: unsafe pptx media path {raw_target!r}")
        if posixpath.splitext(resolved)[1].lower() in _PPTX_RASTER_EXT:
            media.append(resolved)
    return media


def _parse_pptx_slide(budget: _ZipBudget, slide_path: str) -> tuple[list[str], list[str]]:
    raw = budget.read(slide_path, strict=True)
    if not raw:
        return [], []
    try:
        root = ET.fromstring(raw)  # noqa: S314
    except ET.ParseError as exc:
        raise ConversionError(f"indra: invalid pptx slide {slide_path}") from exc
    return _pptx_slide_text(root), _pptx_slide_media(budget, slide_path, root)


class IndraConverter(Converter):
    """Local CPU / Apple Silicon ONNX OCR via Datalab Indra (`indra-ocr`).

    Runs 100% locally (`external = False`) with zero plaintext temp files:
    images are decoded from memory via Pillow, PDFs are rendered page-by-page
    in memory via `pypdfium2`, and PPTX decks are parsed in memory with
    lazy-loaded OCR for embedded raster figures. Optional dependency: when
    `indra-ocr` is not installed (or offline without cached weights),
    `available()` is False and the router transparently falls back to
    `markitdown` and `basic`."""

    name = "indra"
    version = "1"
    external = False
    cost = HEAVY
    accepts = frozenset({PDF, PPTX, "image/png", "image/jpeg", "image/webp", "image/tiff"})

    _lock: ClassVar[threading.Lock] = threading.Lock()
    _cached_engine: ClassVar[object | None] = None

    def __init__(
        self,
        *,
        loader: Callable[[], object] | None = None,
        max_pages: int = INDRA_MAX_PAGES,
        max_pixels: int = INDRA_MAX_PIXELS,
        dpi: float = INDRA_PDF_DPI,
    ) -> None:
        self._loader = loader
        self._instance_engine: object | None = None
        self.max_pages = max_pages
        self.max_pixels = max_pixels
        self.dpi = dpi

    @classmethod
    def clear_cache(cls) -> None:
        with cls._lock:
            cls._cached_engine = None

    def available(self) -> bool:
        if self._loader is not None:
            return True
        if importlib.util.find_spec("indra_ocr") is None:
            return False
        return not (_hf_offline() and not _indra_weights_cached())

    def version_id(self) -> str:
        mod = sys.modules.get("indra_ocr")
        ver = getattr(mod, "__version__", None) if mod is not None else None
        if not isinstance(ver, str) or not ver:
            try:
                ver = importlib.metadata.version("indra-ocr")
            except importlib.metadata.PackageNotFoundError:
                ver = "0"
        return f"{ver}+anagram.{self.version}"

    def _load_converter(self) -> object:
        if self._loader is not None:
            with self._lock:
                if self._instance_engine is None:
                    self._instance_engine = self._loader()
                return self._instance_engine
        with IndraConverter._lock:
            if IndraConverter._cached_engine is None:
                mod = importlib.import_module("indra_ocr")
                IndraConverter._cached_engine = mod.load()
            return IndraConverter._cached_engine

    def _to_ocr_input(self, pil_img: object) -> object:
        gray = pil_img.convert("L")  # type: ignore[attr-defined]
        try:
            import numpy as np

            return np.asarray(gray, dtype=np.uint8)
        except ImportError:
            return gray

    def _safe_scale(self, width_pt: float, height_pt: float) -> float:
        base = self.dpi / 72.0
        area = max(width_pt, 1.0) * max(height_pt, 1.0)
        if area * base * base <= self.max_pixels:
            return base
        return math.sqrt(self.max_pixels / area)

    def _iter_pdf_pages(self, data: bytes) -> tuple[int, Iterator[tuple[int, object, float]]]:
        if not data.startswith(b"%PDF-"):
            raise ConversionError("indra: invalid PDF signature")
        try:
            import pypdfium2 as pdfium
        except ImportError as exc:
            raise ConversionError("indra: pypdfium2 is required for PDF OCR") from exc
        try:
            pdf = pdfium.PdfDocument(data)
        except Exception as exc:
            raise ConversionError(f"indra: failed to open PDF: {exc}") from exc
        total = len(pdf)
        limit = min(total, self.max_pages)

        def _gen() -> Iterator[tuple[int, object, float]]:
            try:
                for idx in range(limit):
                    page = pdf[idx]
                    bitmap = None
                    try:
                        w_pt, h_pt = page.get_size()
                        scale = self._safe_scale(float(w_pt), float(h_pt))
                        bitmap = page.render(scale=scale)
                        pil_img = bitmap.to_pil()
                    finally:
                        if bitmap is not None:
                            bitmap.close()
                        page.close()
                    yield (idx + 1, pil_img, scale)
            finally:
                pdf.close()

        return total, _gen()

    def _iter_image_pages(self, data: bytes) -> tuple[int, Iterator[tuple[int, object, float]]]:
        try:
            from PIL import Image
        except ImportError as exc:
            raise ConversionError("indra: Pillow is required for image OCR") from exc
        try:
            img = Image.open(io.BytesIO(data))
        except Exception as exc:
            raise ConversionError(f"indra: failed to open image: {exc}") from exc
        total = max(1, int(getattr(img, "n_frames", 1)))
        limit = min(total, self.max_pages)

        def _gen() -> Iterator[tuple[int, object, float]]:
            try:
                for idx in range(limit):
                    if idx > 0:
                        img.seek(idx)
                    if img.width * img.height > self.max_pixels:
                        raise ConversionError(
                            f"indra: image exceeds pixel limit ({img.width}x{img.height})"
                        )
                    yield (idx + 1, img.copy(), 1.0)
            finally:
                img.close()

        return total, _gen()

    def _ocr_page(self, engine: object, pil_img: object) -> object:
        arr = self._to_ocr_input(pil_img)
        ocr_fn = getattr(engine, "ocr", None)
        if callable(ocr_fn):
            return ocr_fn(arr)
        if callable(engine):
            return engine(arr)
        raise ConversionError("indra: loaded converter has no callable ocr() method")

    def _ocr_pptx_image(self, engine: object, img_bytes: bytes) -> str:
        try:
            from PIL import Image
        except ImportError as exc:
            raise ConversionError("indra: Pillow is required for image OCR") from exc
        try:
            with Image.open(io.BytesIO(img_bytes)) as img:
                if img.width * img.height > self.max_pixels:
                    raise ConversionError(
                        f"indra: image exceeds pixel limit ({img.width}x{img.height})"
                    )
                pil_img = img.copy()
        except ConversionError:
            raise
        except Exception as exc:
            raise ConversionError(f"indra: failed to open slide image: {exc}") from exc
        page_res = self._ocr_page(engine, pil_img)
        raw_blocks = _extract_raw_blocks(page_res)
        if raw_blocks:
            parts = []
            for rb in raw_blocks:
                bkind, level = _INDRA_LABEL_MAP.get(rb["label"], ("para", 0))
                clean = rb["text"].lstrip("#").strip() if bkind == "heading" else rb["text"]
                parts.append(_render_block_md(bkind, level, clean))
            return "\n\n".join(parts).strip()
        return _page_markdown_text(page_res).strip()

    def _convert_pptx(self, blob: Blob) -> Document:
        try:
            zf = zipfile.ZipFile(io.BytesIO(blob.data))
        except zipfile.BadZipFile as exc:
            raise ConversionError("indra: invalid PPTX zip") from exc
        with zf:
            budget = _ZipBudget(zf)
            all_slides = _pptx_slide_paths(budget)
            total_slides = len(all_slides)
            selected = all_slides[: self.max_pages]
            parsed = [
                (idx, *_parse_pptx_slide(budget, spath))
                for idx, spath in enumerate(selected, start=1)
            ]
            core_title = _pptx_core_title(budget)
            engine: object | None = None
            if any(media for _, _, media in parsed):
                try:
                    engine = self._load_converter()
                except ConversionError:
                    raise
                except Exception as exc:
                    raise ConversionError(
                        f"indra: load failed: {type(exc).__name__}: {exc}"
                    ) from exc
            sections, ocr_count, truncated_images = self._render_pptx_slides(parsed, budget, engine)

        md = "\n\n".join(sections)
        meta: dict = {
            "ocr_images": ocr_count,
            "slides": len(selected),
            "total_slides": total_slides,
        }
        if total_slides > self.max_pages:
            meta["truncated_slides"] = True
        if truncated_images:
            meta["truncated_images"] = True
        return Document(
            markdown=md,
            title=core_title or _first_markdown_title(md),
            blocks=blocks_from_markdown(md),
            meta=meta,
            converter=self.name,
            converter_version=self.version_id(),
            kind="slides",
            prose=True,
            note=None if md.strip() else "indra: no text",
        )

    def _render_pptx_slides(
        self,
        parsed: list[tuple[int, list[str], list[str]]],
        budget: _ZipBudget,
        engine: object | None,
    ) -> tuple[list[str], int, bool]:
        sections: list[str] = []
        seen_media: set[str] = set()
        ocr_count = 0
        truncated_images = False
        for snum, chunks, media_paths in parsed:
            slide_parts = [f"<!-- Slide number: {snum} -->", *chunks]
            for mpath in media_paths:
                if mpath in seen_media:
                    continue
                if ocr_count >= self.max_pages:
                    truncated_images = True
                    continue
                seen_media.add(mpath)
                raw_img = budget.read(mpath, strict=True)
                if raw_img is None or engine is None:
                    continue
                try:
                    ocr_text = self._ocr_pptx_image(engine, raw_img)
                except ConversionError:
                    raise
                except Exception as exc:
                    raise ConversionError(f"indra: {type(exc).__name__}: {exc}") from exc
                ocr_count += 1
                if ocr_text:
                    slide_parts.append(ocr_text)
            sections.append("\n\n".join(slide_parts))
        return sections, ocr_count, truncated_images

    def convert(self, blob: Blob) -> Document:
        if len(blob.data) > INDRA_MAX_BYTES:
            raise ConversionError(f"indra: too large ({len(blob.data)} bytes)")
        if blob.media_type == PPTX:
            return self._convert_pptx(blob)
        try:
            engine = self._load_converter()
        except ConversionError:
            raise
        except Exception as exc:
            raise ConversionError(f"indra: load failed: {type(exc).__name__}: {exc}") from exc

        is_pdf = blob.media_type == PDF
        total_pages, page_iter = (
            self._iter_pdf_pages(blob.data) if is_pdf else self._iter_image_pages(blob.data)
        )
        structured_pages: list[tuple[int, float, list[dict]]] = []
        markdown_pages: list[str] = []
        has_structured = False
        processed = 0

        try:
            for pno, pil_img, scale in page_iter:
                page_res = self._ocr_page(engine, pil_img)
                processed += 1
                raw_blocks = _extract_raw_blocks(page_res)
                if raw_blocks:
                    has_structured = True
                structured_pages.append((pno, scale, raw_blocks))
                markdown_pages.append(_page_markdown_text(page_res))
        except ConversionError:
            raise
        except Exception as exc:
            raise ConversionError(f"indra: {type(exc).__name__}: {exc}") from exc

        meta: dict = {"pages": processed, "total_pages": total_pages}
        if total_pages > self.max_pages:
            meta["truncated_pages"] = True
        kind = "pdf" if is_pdf else "image"

        if has_structured:
            return _build_structured_document(
                structured_pages,
                kind=kind,
                converter_name=self.name,
                converter_version=self.version_id(),
                meta=meta,
            )

        md = "\f".join(markdown_pages)
        blocks = blocks_from_markdown(md)
        if len(markdown_pages) == 1:
            blocks = _ensure_page_spans(blocks, page=1)
        return Document(
            markdown=md,
            title=_first_markdown_title(md),
            blocks=blocks,
            meta=meta,
            converter=self.name,
            converter_version=self.version_id(),
            kind=kind,
            prose=True,
            note=None if md.strip() else "indra: no text",
        )


class DatalabConverter(Converter):
    """Stub only. Datalab (datalab.to) is a remote converter for hard PDFs and
    scans (for local CPU/Apple Silicon ONNX OCR, see `IndraConverter`). It is a
    disclosure recipient: it reads the files of each source that the user turns
    it on for. It is off by default and not built: `available()` is False, so
    the router never selects it. Before it is built, Datalab must confirm in
    writing that it keeps no input (plan, open questions)."""

    name = "datalab"
    version = "0"
    external = True
    recipient = "Datalab (datalab.to)"
    reads = "the files of the sources that you turn it on for"
    paid = True
    cost = REMOTE
    accepts = frozenset({PDF, DOCX, PPTX, "image/png", "image/jpeg", "image/tiff"})

    def available(self) -> bool:
        return False

    def convert(self, blob: Blob) -> Document:
        raise ConversionError("the Datalab converter is not built")

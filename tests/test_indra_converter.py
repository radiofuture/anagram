"""Unit tests for the local Datalab Indra ONNX OCR converter (`IndraConverter`).

Runs 100% offline with injected fakes plus real Pillow / pypdfium2 in-memory
decoding/rendering and the plaintext temp-file canary scan (`no_plaintext_temp`).
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import threading
from dataclasses import dataclass, field

import pytest
from PIL import Image
from tempscan import canary, no_plaintext_temp

from anagram.local.index.convert import (
    CONVERTERS,
    BasicConverter,
    Blob,
    ConversionError,
    IndraConverter,
    MarkItDownConverter,
    Router,
)
from anagram.local.index.convert.document import norm_text
from anagram.sim.writers import pdf_bytes, pdf_layout

pytestmark = pytest.mark.usefixtures("no_network")


@dataclass
class _FakePage:
    markdown: str = ""
    text: str = ""
    blocks: list[dict] = field(default_factory=list)


class _FakeEngine:
    def __init__(self, pages: list[_FakePage]) -> None:
        self.pages = pages
        self.calls: list[tuple[int, int]] = []

    def ocr(self, img) -> _FakePage:
        shape = getattr(img, "shape", None)
        if shape is not None:
            self.calls.append((int(shape[0]), int(shape[1])))
        else:
            self.calls.append(img.size)
        idx = min(len(self.calls) - 1, len(self.pages) - 1)
        return self.pages[idx]


def _make_image(fmt: str, size: tuple[int, int] = (80, 60), frames: int = 1) -> bytes:
    buf = io.BytesIO()
    if frames > 1 and fmt == "TIFF":
        imgs = [Image.new("RGB", size, color=(i * 40 % 255, 120, 200)) for i in range(frames)]
        imgs[0].save(buf, format="TIFF", save_all=True, append_images=imgs[1:])
    else:
        Image.new("RGB", size, color=(240, 240, 240)).save(buf, format=fmt)
    return buf.getvalue()


def _make_pdf(pages: int, tag: str) -> bytes:
    # Build enough paragraphs to span `pages` pages cleanly via pdf_layout.
    blocks: list = [("h1", f"Cryo Study {tag}")]
    for i in range(pages * 16):
        blocks.append(("p", f"Measurement {i} for {tag}: binding affinity Kd = 12 nM."))
    return pdf_bytes(pdf_layout(blocks))


def test_unavailable_by_default_and_registered_cleanly():
    conv = IndraConverter()
    assert conv.name == "indra"
    assert conv.external is False
    assert conv.cost == "heavy"
    assert "application/pdf" in conv.accepts
    assert {"image/png", "image/jpeg", "image/webp", "image/tiff"} <= conv.accepts
    # In standard test/CI environments, indra_ocr is not installed.
    assert conv.available() is False
    assert "indra" in CONVERTERS.names()
    assert CONVERTERS.names()[:3] == ["markitdown", "basic", "datalab"]


def test_offline_guard_respects_hf_hub_cache(monkeypatch, tmp_path):
    fake_spec = importlib.machinery.ModuleSpec("indra_ocr", loader=None)
    monkeypatch.setattr(
        importlib.util, "find_spec", lambda name: fake_spec if name == "indra_ocr" else None
    )
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    monkeypatch.setenv("HF_HUB_CACHE", str(tmp_path))
    monkeypatch.delenv("HUGGINGFACE_HUB_CACHE", raising=False)
    monkeypatch.delenv("HF_HOME", raising=False)

    conv = IndraConverter()
    assert conv.available() is False  # offline and weights not cached

    snap = tmp_path / "models--datalab-to--indra-ocr" / "snapshots" / "abc123"
    snap.mkdir(parents=True)
    assert conv.available() is True  # weights cached locally

    monkeypatch.setenv("HF_HUB_OFFLINE", "0")
    monkeypatch.setenv("HF_HUB_CACHE", str(tmp_path / "empty"))
    assert conv.available() is True  # online allowed


def test_pdf_structured_blocks_spans_and_no_plaintext_temp():
    tag = canary("indra-pdf")
    raw_pdf = _make_pdf(2, tag)
    engine = _FakeEngine(
        [
            _FakePage(
                blocks=[
                    {"label": "title", "bbox": [100, 50, 500, 120], "text": f"Study {tag}"},
                    {
                        "label": "text",
                        "bbox": [100, 140, 500, 220],
                        "text": f"We need GPU hours for {tag}.",
                    },
                ]
            ),
            _FakePage(
                blocks=[
                    {"label": "section_header", "bbox": [100, 60, 420, 110], "text": "Results"},
                    {
                        "label": "table",
                        "bbox": [100, 130, 520, 260],
                        "text": "| a | b |\n| 1 | 2 |",
                    },
                    {"label": "caption", "bbox": [100, 270, 520, 300], "text": "Table 1 summary."},
                ]
            ),
        ]
    )
    conv = IndraConverter(loader=lambda: engine, dpi=144.0)  # scale = 2.0
    assert conv.available() is True

    with no_plaintext_temp(tag):
        doc = conv.convert(Blob(data=raw_pdf, name="scan.pdf", media_type="application/pdf"))

    assert doc.converter == "indra"
    assert doc.kind == "pdf" and doc.prose is True
    assert doc.title == f"Study {tag}"
    assert len(engine.calls) >= 2
    assert doc.meta["pages"] == len(engine.calls)

    page_blocks = [b for b in doc.blocks if b.kind == "page"]
    assert [p.span.page for p in page_blocks[:2]] == [1, 2]

    heading = next(b for b in doc.blocks if b.kind == "heading" and tag in b.text)
    assert heading.level == 1
    assert heading.parent == page_blocks[0].anchor
    assert heading.span.page == 1
    # dpi=144 -> scale=2.0 -> pixel bbox halved into PDF points.
    assert heading.span.bbox == (50.0, 25.0, 250.0, 60.0)

    lines = doc.markdown.split("\n")
    for b in doc.blocks:
        if b.kind != "page":
            first, last = b.span.lines
            held = norm_text(" ".join(lines[first - 1 : last]))
            assert norm_text(b.text) in held


def test_markdown_fallback_gives_page_spans_for_single_and_multi_page():
    # Single-page image fallback -> Span(page=1) on every block.
    tag = canary("indra-img")
    png = _make_image("PNG")
    engine = _FakeEngine([_FakePage(markdown=f"# Gel {tag}\n\nBand intensity measured.")])
    conv = IndraConverter(loader=lambda: engine)
    with no_plaintext_temp(tag):
        doc = conv.convert(Blob(data=png, name="gel.png", media_type="image/png"))
    assert doc.kind == "image" and doc.prose is True
    assert doc.title == f"Gel {tag}"
    assert doc.blocks and all(b.span is not None and b.span.page == 1 for b in doc.blocks)

    # Multi-frame TIFF fallback -> pages 1 and 2 via \f page breaks.
    tiff = _make_image("TIFF", frames=2)
    engine2 = _FakeEngine(
        [
            _FakePage(markdown="# Frame One\n\nFirst scan."),
            _FakePage(markdown="# Frame Two\n\nSecond scan."),
        ]
    )
    doc2 = IndraConverter(loader=lambda: engine2).convert(
        Blob(data=tiff, name="stack.tiff", media_type="image/tiff")
    )
    assert doc2.meta == {"pages": 2, "total_pages": 2}
    pages = [b for b in doc2.blocks if b.kind == "page"]
    assert [p.span.page for p in pages] == [1, 2]
    assert any(b.span.page == 2 and "Second scan." in b.text for b in doc2.blocks)


@pytest.mark.parametrize(
    ("fmt", "mt", "name"),
    [("JPEG", "image/jpeg", "a.jpg"), ("WEBP", "image/webp", "a.webp")],
)
def test_decodes_jpeg_and_webp_in_memory(fmt, mt, name):
    raw = _make_image(fmt, size=(64, 48))
    engine = _FakeEngine([_FakePage(text="Scanned lab note.")])
    doc = IndraConverter(loader=lambda: engine).convert(Blob(data=raw, name=name, media_type=mt))
    assert doc.markdown == "Scanned lab note."
    assert engine.calls == [(48, 64)]


def test_lazy_thread_safe_model_cache():
    loads = 0
    gate = threading.Barrier(4)
    engine = _FakeEngine([_FakePage(markdown="ok")])

    def load_once():
        nonlocal loads
        loads += 1
        return engine

    conv = IndraConverter(loader=load_once)
    png = _make_image("PNG")
    results: list[str] = []

    def worker():
        gate.wait()
        doc = conv.convert(Blob(data=png, name="a.png", media_type="image/png"))
        results.append(doc.markdown)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert loads == 1
    assert results == ["ok"] * 4


def test_dos_bounds_and_invalid_inputs():
    engine = _FakeEngine([_FakePage(markdown="page")])
    # Pixel bomb rejected before decoding.
    tiny_limit = IndraConverter(loader=lambda: engine, max_pixels=100)
    with pytest.raises(ConversionError, match="pixel limit"):
        tiny_limit.convert(
            Blob(data=_make_image("PNG", (20, 20)), name="big.png", media_type="image/png")
        )

    # PDF page cap truncates cleanly with metadata flag.
    raw_pdf = _make_pdf(3, "cap")
    capped = IndraConverter(loader=lambda: engine, max_pages=1)
    doc = capped.convert(Blob(data=raw_pdf, name="many.pdf", media_type="application/pdf"))
    assert doc.meta["pages"] == 1
    assert doc.meta["total_pages"] >= 2
    assert doc.meta["truncated_pages"] is True

    # Invalid PDF signature / corrupt image raise ConversionError.
    conv = IndraConverter(loader=lambda: engine)
    with pytest.raises(ConversionError, match="invalid PDF"):
        conv.convert(Blob(data=b"not a pdf", name="bad.pdf", media_type="application/pdf"))
    with pytest.raises(ConversionError, match="failed to open image"):
        conv.convert(Blob(data=b"not an image", name="bad.png", media_type="image/png"))


def test_router_priority_preference_and_fallback():
    raw_pdf = _make_pdf(1, "route")
    ok_indra = IndraConverter(loader=lambda: _FakeEngine([_FakePage(markdown="OCR text")]))
    convs = [MarkItDownConverter(), BasicConverter(), ok_indra]

    # When Indra is available, Router tries it ahead of MarkItDown and Basic.
    r = Router(convs)
    assert [c.name for c in r.candidates("application/pdf")] == ["indra", "markitdown", "basic"]
    assert (
        r.convert(Blob(data=raw_pdf, name="p.pdf", media_type="application/pdf")).converter
        == "indra"
    )

    # Explicit user preference overrides default priority.
    pref = Router(convs, prefer=["markitdown"])
    assert [c.name for c in pref.candidates("application/pdf")] == ["markitdown", "indra", "basic"]

    # When Indra fails (e.g., offline weights missing or runtime error), Router falls back.
    def broken_loader():
        raise OSError("LocalEntryNotFoundError: weights not cached offline")

    failing_indra = IndraConverter(loader=broken_loader)
    fb = Router([MarkItDownConverter(), BasicConverter(), failing_indra])
    doc = fb.convert(Blob(data=raw_pdf, name="p.pdf", media_type="application/pdf"))
    assert doc.converter == "markitdown"
    assert "Cryo Study route" in doc.markdown


# ------------------------------------------------------------------ PPTX OCR


def _make_pptx_zip(
    slides: list[tuple[str, str, list[tuple[str, str]]]],
    media: dict[str, bytes] | None = None,
    *,
    slide_order: list[int] | None = None,
    extra_rels: dict[int, list[tuple[str, str, str | None]]] | None = None,
    include_pres: bool = True,
) -> bytes:
    """Build a minimal valid PPTX archive in memory with custom slides, media, and rels."""
    import zipfile

    ns_p = "http://schemas.openxmlformats.org/presentationml/2006/main"
    ns_a = "http://schemas.openxmlformats.org/drawingml/2006/main"
    ns_r = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    ns_rel = "http://schemas.openxmlformats.org/package/2006/relationships"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        order = slide_order or list(range(1, len(slides) + 1))
        if include_pres:
            sld_ids = "".join(f'<p:sldId id="{255 + n}" r:id="rId{n}"/>' for n in order)
            zf.writestr(
                "ppt/presentation.xml",
                f'<p:presentation xmlns:p="{ns_p}" xmlns:r="{ns_r}">'
                f"<p:sldIdLst>{sld_ids}</p:sldIdLst></p:presentation>",
            )
            pres_rels = "".join(
                f'<Relationship Id="rId{n}" Type="slide" Target="slides/slide{n}.xml"/>'
                for n in range(1, len(slides) + 1)
            )
            zf.writestr(
                "ppt/_rels/presentation.xml.rels",
                f'<Relationships xmlns="{ns_rel}">{pres_rels}</Relationships>',
            )
        for idx, (title, body, blips) in enumerate(slides, start=1):
            blip_xml = "".join(
                f'<p:pic><p:blipFill><a:blip r:embed="{rid}"/></p:blipFill></p:pic>'
                for rid, _target in blips
            )
            zf.writestr(
                f"ppt/slides/slide{idx}.xml",
                f'<p:sld xmlns:p="{ns_p}" xmlns:a="{ns_a}" xmlns:r="{ns_r}"><p:cSld><p:spTree>'
                f"<p:sp><p:txBody><a:p><a:r><a:t>{title}</a:t></a:r></a:p></p:txBody></p:sp>"
                f"<p:sp><p:txBody><a:p><a:r><a:t>{body}</a:t></a:r></a:p></p:txBody></p:sp>"
                f"{blip_xml}</p:spTree></p:cSld></p:sld>",
            )
            rel_entries = [
                f'<Relationship Id="{rid}" Type="image" Target="{target}"/>'
                for rid, target in blips
            ]
            for rid, target, mode in (extra_rels or {}).get(idx, ()):
                m_attr = f' TargetMode="{mode}"' if mode else ""
                rel_entries.append(
                    f'<Relationship Id="{rid}" Type="image" Target="{target}"{m_attr}/>'
                )
            if rel_entries:
                zf.writestr(
                    f"ppt/slides/_rels/slide{idx}.xml.rels",
                    f'<Relationships xmlns="{ns_rel}">{"".join(rel_entries)}</Relationships>',
                )
        for mpath, mbytes in (media or {}).items():
            zf.writestr(mpath, mbytes)
    return buf.getvalue()


def test_pptx_text_and_embedded_images_ocr_spans_and_no_temp():
    from anagram.local.index.convert.document import wire_blocks_v1
    from anagram.local.index.media import PPTX
    from anagram.local.understanding import titles

    tag = canary("indra-pptx")
    png = _make_image("PNG", (64, 48))
    jpg = _make_image("JPEG", (64, 48))
    raw = _make_pptx_zip(
        slides=[
            ("Slide One", f"Intro text {tag}", [("rImg1", "../media/fig1.png")]),
            ("Slide Two", "Second slide text", [("rImg2", "../media/fig2.jpg")]),
        ],
        media={"ppt/media/fig1.png": png, "ppt/media/fig2.jpg": jpg},
    )
    engine = _FakeEngine(
        [
            _FakePage(markdown=f"Figure 1 shows binding curve for {tag}."),
            _FakePage(blocks=[{"label": "caption", "text": "Figure 2 gel quantification."}]),
        ]
    )
    conv = IndraConverter(loader=lambda: engine)
    assert PPTX in conv.accepts

    with no_plaintext_temp(tag):
        doc = conv.convert(Blob(data=raw, name="deck.pptx", media_type=PPTX))

    assert doc.converter == "indra" and doc.kind == "slides" and doc.prose is True
    assert titles.is_slides(doc.markdown)
    assert f"Figure 1 shows binding curve for {tag}." in doc.markdown
    assert "Figure 2 gel quantification." in doc.markdown
    assert doc.meta == {"ocr_images": 2, "slides": 2, "total_slides": 2}
    assert len(engine.calls) == 2

    slide_blocks = [b for b in doc.blocks if b.kind == "slide"]
    assert [b.span.slide for b in slide_blocks] == [1, 2]
    assert all(b.span.lines is not None for b in doc.blocks)
    wire = wire_blocks_v1(doc.blocks)
    assert [w["anchor"] for w in wire if w["kind"] == "slide"] == ["slide-1", "slide-2"]


def test_pptx_logo_deduplication_and_presentation_slide_order():
    from anagram.local.index.media import PPTX

    logo = _make_image("PNG", (32, 32))
    raw = _make_pptx_zip(
        slides=[
            ("First XML", "Body A", [("rLogo", "../media/logo.png")]),
            ("Second XML", "Body B", [("rLogo", "../media/logo.png")]),
            ("Third XML", "Body C", [("rLogo", "../media/logo.png")]),
        ],
        media={"ppt/media/logo.png": logo},
        slide_order=[2, 1, 3],
    )
    engine = _FakeEngine([_FakePage(markdown="University Logo")])
    doc = IndraConverter(loader=lambda: engine).convert(
        Blob(data=raw, name="ordered.pptx", media_type=PPTX)
    )
    # Logo OCR'd exactly once across 3 slides.
    assert len(engine.calls) == 1
    assert doc.meta["ocr_images"] == 1
    assert doc.markdown.count("University Logo") == 1
    # Presentation order respected: slide 2 appears before slide 1.
    assert doc.markdown.index("Second XML") < doc.markdown.index("First XML")


def test_pptx_lazy_load_skips_engine_for_text_only_svg_and_external_links():
    from anagram.local.index.media import PPTX

    loads = 0

    def must_not_load():
        nonlocal loads
        loads += 1
        raise AssertionError("engine should not be loaded for decks without raster images")

    raw = _make_pptx_zip(
        slides=[
            (
                "Text Only",
                "Vector SVG and external link only",
                [("rSvg", "../media/diagram.svg"), ("rExt", "https://evil.example/img.png")],
            )
        ],
        media={"ppt/media/diagram.svg": b"<svg></svg>"},
        extra_rels={1: [("rExt", "https://evil.example/img.png", "External")]},
        include_pres=False,  # also tests numeric slide(\d+).xml fallback
    )
    # Replace rExt in slide1 rels cleanly by keeping only svg + external.
    conv = IndraConverter(loader=must_not_load)
    # Build clean archive where rExt has TargetMode="External".
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw)) as zin, zipfile.ZipFile(buf, "w") as zout:
        for item in zin.infolist():
            if item.filename == "ppt/slides/_rels/slide1.xml.rels":
                zout.writestr(
                    item.filename,
                    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                    '<Relationship Id="rSvg" Type="image" Target="../media/diagram.svg"/>'
                    '<Relationship Id="rExt" Type="image" Target="https://evil.example/img.png"'
                    ' TargetMode="External"/></Relationships>',
                )
            else:
                zout.writestr(item, zin.read(item.filename))
    doc = conv.convert(Blob(data=buf.getvalue(), name="text.pptx", media_type=PPTX))
    assert loads == 0
    assert doc.meta["ocr_images"] == 0
    assert "Text Only" in doc.markdown


def test_pptx_rejects_path_traversal_zip_limits_and_router_falls_back(monkeypatch):
    from anagram.local.index import extract
    from anagram.local.index.media import PPTX

    engine = _FakeEngine([_FakePage(markdown="ok")])
    conv = IndraConverter(loader=lambda: engine)

    # 1. Path traversal in slide .rels rejected with ConversionError.
    traversal = _make_pptx_zip(
        slides=[("Bad", "Deck", [("rBad", "../../etc/passwd.png")])],
        media={"etc/passwd.png": _make_image("PNG", (16, 16))},
    )
    with pytest.raises(ConversionError, match="unsafe pptx media path"):
        conv.convert(Blob(data=traversal, name="evil.pptx", media_type=PPTX))

    # 2. Shared ZIP budget limit rejects oversized deck.
    raw = _make_pptx_zip(
        slides=[("Big", "A" * 500, [("r1", "../media/a.png")])],
        media={"ppt/media/a.png": _make_image("PNG", (64, 64))},
    )
    monkeypatch.setattr(extract, "MAX_ZIP_TOTAL", 100)
    with pytest.raises(ConversionError, match="zip size limit"):
        conv.convert(Blob(data=raw, name="bomb.pptx", media_type=PPTX))
    monkeypatch.undo()

    # 3. Router falls back to markitdown when Indra loader fails on a deck with images.
    from pptx import Presentation

    prs = Presentation()
    s = prs.slides.add_slide(prs.slide_layouts[1])
    s.shapes.title.text = "Fallback Deck"
    s.placeholders[1].text = "Important text"
    s.shapes.add_picture(io.BytesIO(_make_image("PNG", (32, 32))), 0, 0)
    buf = io.BytesIO()
    prs.save(buf)

    def broken():
        raise RuntimeError("weights missing")

    fb = Router([MarkItDownConverter(), BasicConverter(), IndraConverter(loader=broken)])
    doc = fb.convert(Blob(data=buf.getvalue(), name="fb.pptx", media_type=PPTX))
    assert doc.converter == "markitdown"
    assert "Fallback Deck" in doc.markdown


def test_pptx_tables_core_title_caps_pixel_limit_and_corrupt_inputs():
    import zipfile

    from anagram.local.index.media import PPTX

    ns_p = "http://schemas.openxmlformats.org/presentationml/2006/main"
    ns_a = "http://schemas.openxmlformats.org/drawingml/2006/main"
    ns_r = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    ns_rel = "http://schemas.openxmlformats.org/package/2006/relationships"
    ns_dc = "http://purl.org/dc/elements/1.1/"

    # Slide with table + core.xml title + 2 unique images capped by max_pages=1.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr(
            "docProps/core.xml", f'<core xmlns:dc="{ns_dc}"><dc:title>Deck Title</dc:title></core>'
        )
        zf.writestr(
            "ppt/slides/slide1.xml",
            f'<p:sld xmlns:p="{ns_p}" xmlns:a="{ns_a}" xmlns:r="{ns_r}"><p:cSld><p:spTree>'
            f"<p:sp><p:txBody><a:p><a:r><a:t>Overview</a:t></a:r></a:p></p:txBody></p:sp>"
            f"<a:tbl><a:tr><a:tc><a:p><a:r><a:t>A</a:t></a:r></a:p></a:tc>"
            f"<a:tc><a:p><a:r><a:t>1</a:t></a:r></a:p></a:tc></a:tr></a:tbl>"
            f'<p:pic><p:blipFill><a:blip r:embed="r1"/></p:blipFill></p:pic>'
            f'<p:pic><p:blipFill><a:blip r:embed="r2"/></p:blipFill></p:pic>'
            f"</p:spTree></p:cSld></p:sld>",
        )
        zf.writestr(
            "ppt/slides/slide2.xml",
            f'<p:sld xmlns:p="{ns_p}" xmlns:a="{ns_a}"><p:cSld><p:spTree>'
            f"<p:sp><p:txBody><a:p><a:r><a:t>Second</a:t></a:r></a:p></p:txBody></p:sp>"
            f"</p:spTree></p:cSld></p:sld>",
        )
        zf.writestr(
            "ppt/slides/_rels/slide1.xml.rels",
            f'<Relationships xmlns="{ns_rel}">'
            '<Relationship Id="r1" Type="image" Target="../media/a.png"/>'
            '<Relationship Id="r2" Type="image" Target="../media/b.png"/>'
            "</Relationships>",
        )
        zf.writestr("ppt/media/a.png", _make_image("PNG", (20, 20)))
        zf.writestr("ppt/media/b.png", _make_image("PNG", (20, 20)))

    engine = _FakeEngine([_FakePage(markdown="OCR A")])
    capped = IndraConverter(loader=lambda: engine, max_pages=1)
    doc = capped.convert(Blob(data=buf.getvalue(), name="deck.pptx", media_type=PPTX))
    assert doc.title == "Deck Title"
    assert "| A | 1 |" in doc.markdown
    assert doc.meta["truncated_slides"] is True
    assert doc.meta["truncated_images"] is True
    assert doc.meta["ocr_images"] == 1

    # Pixel bomb on embedded slide image raises ConversionError.
    tiny_px = IndraConverter(loader=lambda: engine, max_pixels=100)
    with pytest.raises(ConversionError, match="pixel limit"):
        tiny_px.convert(Blob(data=buf.getvalue(), name="deck.pptx", media_type=PPTX))

    # Corrupt zip and invalid slide XML raise ConversionError.
    conv = IndraConverter(loader=lambda: engine)
    with pytest.raises(ConversionError, match="invalid PPTX zip"):
        conv.convert(Blob(data=b"not a zip", name="bad.pptx", media_type=PPTX))
    bad_xml = io.BytesIO()
    with zipfile.ZipFile(bad_xml, "w") as zf:
        zf.writestr("ppt/slides/slide1.xml", "<broken")
    with pytest.raises(ConversionError, match="invalid pptx slide"):
        conv.convert(Blob(data=bad_xml.getvalue(), name="badxml.pptx", media_type=PPTX))

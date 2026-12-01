"""Browser test of network matching with the demo community: the matching
enclave of the demo network (simulated profile) gives Chen a proposal; Chen
says yes on the "Network matching" screen; the reveal comes live, with no
reload, when Okafor said yes too. Matching runs only in the enclave;
the node relays sealed messages.

Skipped when Playwright or its Chromium is not installed. Set
ANAGRAM_UI_SHOTS=DIR to save screenshots.
"""

from __future__ import annotations

import pytest
from test_ui_browser import page_scroll, shot
from uikit import clean, copy, ready

sync_api = pytest.importorskip("playwright.sync_api")

from anagram.sim.demo import Demo  # noqa: E402

expect = sync_api.expect


@pytest.fixture
def enclave_demo(tmp_path):
    """The demo with each person on; the demo says yes for all but Chen.
    The next day gives the proposals. The demo runs on the real clock: a
    setup in the hours before the day's cut (23:00 UTC) joins the round of
    the day after, so one more day may be needed."""
    d = Demo(tmp_path / "demo", large_bytes=4096).start()
    assert d.ready_all() == []
    d.autopilot(d.people[0])
    for _ in range(2):
        d.next_day()
        if any(c["kind"] == "proposal" for c in d.people[0].service.enclave.state()["cards"]):
            break
    yield d
    d.stop()


def say_yes_to_open_proposals(page) -> None:
    """Chen fills in the card and says yes on each proposal with no answer
    yet (the card says that no answer counts as "not now")."""
    yes = copy("netmatch.yes")
    open_cards = page.locator("article.ag-card", has_text=copy("netmatch.reasons")).filter(
        has_text=copy("netmatch.unset")
    )
    for _ in range(open_cards.count()):
        card = open_cards.first
        # The card comes from the account; Chen opens it to set these values.
        change = card.get_by_role("button", name=copy("netmatch.card_edit"))
        if change.count():
            change.click()
        for key, value in (("name", "Mei-Lin Chen"), ("institution", "Northbridge University"),
                           ("email", "mchen@northbridge.example")):  # fmt: skip
            card.get_by_label(copy(f"netmatch.card_{key}")).fill(value)
        before = open_cards.count()
        card.get_by_role("button", name=yes).click()
        expect(open_cards).to_have_count(before - 1)


def test_a_proposal_and_a_live_reveal(browser, enclave_demo):  # noqa: F811
    d = enclave_demo
    chen = d.people[0]
    ctx = browser.new_context(viewport={"width": 390, "height": 844}, color_scheme="dark")
    page = ctx.new_page()
    faults = clean(page)
    page.goto(chen.url)
    page.goto(chen.url.split("/open/")[0] + "/#/network-matching")
    ready(page, "netmatch")
    expect(page.get_by_text(copy("netmatch.simulated"))).to_be_visible()
    # A proposal names no peer: Chen says yes to each one. A slot holds one
    # item for each person and day, so more proposals can come on later
    # days; Chen says yes to each one when it comes.
    cards = page.locator("article.ag-card", has_text=copy("netmatch.reasons"))
    expect(cards.first).to_be_visible()
    shot(page, "30-proposal-390-dark")
    say_yes_to_open_proposals(page)

    loads: list[str] = []
    page.on("framenavigated", lambda f: loads.append(f.url))
    reveal = page.get_by_role("article", name=copy("netmatch.reveal", name="Chidi Okafor"))
    for _ in range(8):  # the answers go out; both said yes; the reveal
        d.next_day()
        if reveal.count():
            break
        say_yes_to_open_proposals(page)
    expect(reveal).to_be_visible()
    assert loads == []
    shot(page, "31-reveal-390-dark")
    scroll = page_scroll(page)
    assert not scroll, f"horizontal page scroll at 390 px: {scroll}"
    ctx.close()
    assert not faults, faults


def test_unified_netmatch_scope_memory_provenance_and_inline_forget(browser, enclave_demo):
    """Plan B unified UX: scope strip, inline composer + Approve changes bar,
    searchable background memory with real pack.v1 kinds, clickable local
    provenance chips on proposals, inline Forget without DeclineArchive, and
    zero horizontal overflow at 1280 px light and 390 px dark."""
    d = enclave_demo
    chen = d.people[0]

    # Attach real local basis provenance to Chen's uploaded pack and add real
    # pack.v1 readings so background memory and provenance chips render live.
    with chen.service.session(index=True) as (c, idx):
        own_items = idx.items(own_only=True)
        assert own_items
        basis_id = f"{own_items[0].source_id}:{own_items[0].key}"
        expected_ref = idx.item_ref(own_items[0].source_id, own_items[0].key)
        st = c.enclave._load()
        for ver, packed in st["packs"].items():
            st["pack_basis"][ver] = {
                ln["id"]: [basis_id]
                for side in ("offers", "wants")
                for ln in (packed.get(side) or ())
            }
        st["draft_readings"] = [
            {
                "concepts": [],
                "confidence": "high",
                "kind": "stuck_on",
                "text": "Cryo-EM ice thickness drift on fragile grids",
            },
            {
                "concepts": [],
                "confidence": "med",
                "kind": "tacit_skill",
                "text": "Automated vitrification blot calibration",
            },
        ]
        if isinstance(st.get("approved"), dict):
            st["approved"]["readings"] = list(st["draft_readings"])
        c.enclave._save(st)

    for viewport, scheme in (
        ({"width": 1280, "height": 900}, "light"),
        ({"width": 390, "height": 844}, "dark"),
    ):
        ctx = browser.new_context(viewport=viewport, color_scheme=scheme)
        page = ctx.new_page()
        faults = clean(page)
        page.goto(chen.url)
        page.goto(chen.url.split("/open/")[0] + "/#/network-matching")
        ready(page, "netmatch")

        # Scope strip + Manage sources link + unified panel heading.
        expect(page.get_by_role("heading", name=copy("netmatch.panel_title"))).to_be_visible()
        expect(page.get_by_role("link", name=copy("netmatch.manage_sources"))).to_have_attribute(
            "href", "#/sources"
        )

        # Collapsed background memory opens and filters by kind chip and query text.
        memory_toggle = page.locator("summary", has_text="Background memory:")
        expect(memory_toggle).to_be_visible()
        memory_toggle.click()
        expect(page.get_by_text("Cryo-EM ice thickness drift on fragile grids")).to_be_visible()
        expect(page.get_by_text("Automated vitrification blot calibration")).to_be_visible()
        page.get_by_role("button", name=copy("netmatch.reading_tacit_skill"), exact=True).click()
        expect(page.get_by_text("Automated vitrification blot calibration")).to_be_visible()
        expect(page.get_by_text("Cryo-EM ice thickness drift on fragile grids")).to_be_hidden()
        page.get_by_role("button", name=copy("netmatch.readings_all"), exact=True).click()
        page.get_by_label(copy("netmatch.readings_filter_label")).fill("ice thickness")
        expect(page.get_by_text("Cryo-EM ice thickness drift on fragile grids")).to_be_visible()
        expect(page.get_by_text("Automated vitrification blot calibration")).to_be_hidden()

        # Proposal card shows clickable local provenance chip and inline Forget button.
        card = page.locator("article.ag-card", has_text=copy("netmatch.reasons")).first
        expect(card).to_be_visible()
        chip = card.locator("a.ag-nm-source-chip").first
        expect(chip).to_be_visible()
        href_attr = chip.get_attribute("href")
        assert href_attr == f"#/item/{expected_ref.replace(':', '%3A')}"

        # Layout check with memory open and provenance chips visible.
        scroll = page_scroll(page)
        assert not scroll, f"horizontal scroll at {viewport} ({scheme}): {scroll}"

        if scheme == "light":
            # Inline composer adds a line and surfaces the inline Approve changes bar.
            page.get_by_label(copy("netmatch.add_input")).fill("Shared cryo-ET tilt series QC")
            page.get_by_role("button", name=copy("netmatch.add"), exact=True).click()
            expect(page.get_by_text(copy("netmatch.draft_not_approved"))).to_be_visible()
            page.get_by_role("button", name=copy("netmatch.approve_new")).click()
            expect(page.get_by_text(copy("netmatch.draft_not_approved"))).to_be_hidden()

            # Answering "No" must NOT render a second DeclineArchive list of reasons.
            reason_rows_before = card.locator(".ag-nm-reason-row").count()
            card.get_by_role("button", name=copy("netmatch.no"), exact=True).click()
            expect(card.locator(".ag-nm-reason-row")).to_have_count(reason_rows_before)

            # Inline Forget marks the matched reason as Forgotten.
            card.locator(".ag-nm-reason-row button.ag-nm-trash").first.click()
            expect(card.get_by_text(copy("netmatch.reason_forgotten_tag")).first).to_be_visible()

            # Clicking the provenance chip navigates directly to the local item screen.
            chip.click()
            ready(page, "item")

        ctx.close()
        assert not faults, faults


def test_browser_whereof_byo_local_ui_and_basic_mode_note(browser, tmp_path) -> None:
    """Verify in real headless Chromium:
    1. `parts/model_form.js:whereOf()` classifies loopback `openai_compatible`
       profiles (`127.0.0.1`, `localhost`, `[::1]`) as `'local'` (zero
       external-university warning), and remote URLs as `'university'`.
    2. Account -> Model -> "This computer" displays detected local servers
       (LM Studio + llama-server) AND "Use another local model server" disclosure
       with Test connection + Use this model.
    3. Network matching shows the subtle non-blocking basic-mode note linking
       to `#/account?section=models-title` when `draft_mode === 'basic'`, and
       hides it once a local model is connected.
    """
    import httpx
    from enclavestack import LOG_URL, Stack
    from test_byo_local_models_and_fallback import chat

    from anagram.models.embed import FakeEmbedder
    from anagram.shell.ui.server import UIServer
    from anagram.shell.ui.service import UIService

    stack = Stack(tmp_path)
    home = stack.root / "people" / "ui_t3"
    stack.net.join(home, "fake-ui-t3", "UI T3")
    svc = UIService(
        home,
        transport=stack.net.transport,
        clock=stack.clock,
        embedder=FakeEmbedder(),
    )
    svc.models.local_default = False

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "http://127.0.0.1:1234/v1/models":
            return httpx.Response(200, json={"data": [{"id": "qwen2.5-7b-instruct"}]})
        if url == "http://127.0.0.1:8080/v1/models":
            return httpx.Response(200, json={"data": [{"id": "llama-3.2.gguf"}]})
        if url.endswith("/chat/completions"):
            return httpx.Response(200, json=chat('{"ok": true}'))
        raise httpx.ConnectError("closed")

    svc.models.transport = httpx.MockTransport(handler)
    svc.account.kit_saved()
    svc.account.set_identity("UI T3", "05dxps055", "Test University")
    with svc.session() as c:
        c.enclave.set_settings(LOG_URL, stack.pins.to_json(), allow_remote_simulated=True)

    srv = UIServer(svc).start()
    ctx = browser.new_context(viewport={"width": 1280, "height": 900}, color_scheme="light")
    page = ctx.new_page()
    faults = clean(page)
    try:
        page.goto(srv.url + "#/network-matching")
        ready(page, "netmatch")
        link = page.get_by_role("link", name=copy("netmatch.basic_mode_link"))
        expect(link).to_be_visible()
        expect(link).to_have_attribute("href", "#/account?section=models-title")

        where_results = page.evaluate(
            """async () => {
              const { isLoopbackUrl, whereOf } = await import('/static/js/parts/model_form.js');
              return {
                lm: whereOf({ provider: 'openai_compatible', base_url: 'http://127.0.0.1:1234/v1' }),
                lh: whereOf({ provider: 'openai_compatible', base_url: 'http://localhost:8080/v1' }),
                v6: whereOf({ provider: 'openai_compatible', base_url: 'http://[::1]:8000/v1' }),
                uni: whereOf({ provider: 'openai_compatible', base_url: 'https://llm.example.edu/v1' }),
                ol: whereOf({ provider: 'ollama' }),
                userinfo: isLoopbackUrl('http://user@127.0.0.1:1234/v1'),
                query: isLoopbackUrl('http://127.0.0.1:1234/v1?x=1'),
                frag: isLoopbackUrl('http://127.0.0.1:1234/v1#frag'),
              };
            }"""
        )
        assert where_results == {
            "lm": "local",
            "lh": "local",
            "v6": "local",
            "uni": "university",
            "ol": "local",
            "userinfo": False,
            "query": False,
            "frag": False,
        }

        link.click()
        ready(page, "account")
        page.get_by_role("button", name="Choose a model").click()
        expect(page.get_by_text("LM Studio", exact=True)).to_be_visible()
        expect(page.get_by_text("llama.cpp (llama-server)", exact=True)).to_be_visible()

        page.get_by_text(copy("models.local_other")).click()
        page.get_by_label(copy("models.local_url")).fill("http://127.0.0.1:1234")
        page.get_by_label(copy("models.local_custom_model")).fill("qwen2.5-7b-instruct")
        page.get_by_role("button", name=copy("models.local_test")).click()
        expect(page.get_by_text("Connected (")).to_be_visible()
        page.locator(".ag-local-custom").get_by_role("button", name=copy("models.add_use")).click()
        expect(page.get_by_text("A local model keeps all text on this computer.")).to_be_visible()

        page.goto(srv.url.split("/open/")[0] + "/#/network-matching")
        ready(page, "netmatch")
        expect(page.get_by_role("link", name=copy("netmatch.basic_mode_link"))).to_have_count(0)
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        assert faults == []
    finally:
        ctx.close()
        srv.stop()


def test_persona_role_switch_stale_banner_and_ambient_nudge(browser, tmp_path, monkeypatch):
    """Switching to Field strategist in manual mode shows the subtle stale-draft
    banner and gentle opt-in ambient nudge (without ever auto-enabling ambient),
    and clicking Refresh draft clears the stale banner."""
    import functools

    from enclavestack import LOG_URL, Stack

    from anagram.local.sources import FolderConnector
    from anagram.models.embed import FakeEmbedder
    from anagram.network.api import EnclaveMatching
    from anagram.shell.ui.server import UIServer
    from anagram.shell.ui.service import UIService

    stack = Stack(tmp_path / "stack-persona-ui")
    monkeypatch.setattr(
        "anagram.shell.client.EnclaveMatching",
        functools.partial(EnclaveMatching, connect=stack.connect),
    )
    home = stack.root / "people" / "strategist-ui"
    stack.net.join(home, "fake-strategist-ui", "Strategist UI")
    svc = UIService(
        home,
        transport=stack.net.transport,
        clock=stack.clock,
        embedder=FakeEmbedder(),
    )
    svc.models.local_default = False
    svc.account.kit_saved()
    svc.account.set_identity("Strategist UI", "05dxps055", "Test University")

    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "tiling-roadmap.md").write_text(
        "We can share our gap map for open cell-free synthesis. "
        "We need domain experts to validate our feasibility assumption.",
        encoding="utf-8",
    )
    with svc.session(index=True) as (_, idx):
        idx.add_source(FolderConnector(docs))
        idx.scan(process=True)
    with svc.session() as c:
        c.enclave.set_settings(LOG_URL, stack.pins.to_json(), allow_remote_simulated=True)

    # Switch role in manual mode -> marks draft stale.
    svc.account.set_identity(
        "Strategist UI", "05dxps055", "Test University", persona="field_strategist"
    )

    srv = UIServer(svc).start()
    ctx = browser.new_context(viewport={"width": 1280, "height": 900}, color_scheme="light")
    page = ctx.new_page()
    faults = clean(page)
    try:
        page.goto(srv.url + "#/network-matching")
        ready(page, "netmatch")
        # Gentle opt-in ambient nudge is shown, and ambient switch is NOT auto-checked!
        expect(page.get_by_text(copy("netmatch.ambient_nudge_shifting"))).to_be_visible()
        expect(page.locator("#nm-ambient")).not_to_be_checked()
        # Manual-mode stale banner is visible; clicking Refresh draft clears it.
        expect(page.get_by_text(copy("netmatch.persona_draft_stale"))).to_be_visible()
        page.get_by_role("button", name=copy("netmatch.persona_refresh_draft")).click()
        expect(page.get_by_text(copy("netmatch.persona_draft_stale"))).to_have_count(0)
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        assert faults == []
    finally:
        ctx.close()
        srv.stop()

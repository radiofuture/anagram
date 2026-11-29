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

"""Fumo num navegador real (Chromium): o utilizador entra, abre as páginas principais, o menu agrupado abre, não há erros de JavaScript e
as páginas mostram o seu conteúdo. Corre no CI (job «ui») e localmente se o Playwright e o Chromium estiverem instalados."""
from __future__ import annotations

import os
import shutil
import threading
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

CHROME = os.environ.get("OMX_CHROMIUM") or next((p for p in ("/opt/pw-browsers/chromium/chrome", "/opt/pw-browsers/chromium") if Path(p).is_file()), None)
SHOTS = Path(os.environ.get("OMX_UI_SHOTS", "ui-screenshots"))


@pytest.fixture()
def live(app):
    from werkzeug.serving import make_server

    from omxpatch.extensions import db
    from tests.test_ui_pages import _seed
    _seed(db.session.get(__import__("omxpatch.models", fromlist=["Tenant"]).Tenant, 1))
    srv = make_server("127.0.0.1", 0, app, threaded=True)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


@pytest.fixture()
def page(live):
    with sync_api.sync_playwright() as pw:
        try:
            kw = {"executable_path": CHROME} if CHROME else {}
            browser = pw.chromium.launch(args=["--no-sandbox"], **kw)
        except Exception as exc:  # noqa: BLE001
            pytest.skip(f"Chromium indisponível: {exc}")
        ctx = browser.new_context(viewport={"width": 1360, "height": 900})
        pg = ctx.new_page()
        pg.errors = []
        pg.on("pageerror", lambda e: pg.errors.append(f"pageerror: {e}"))
        pg.on("console", lambda m: pg.errors.append(f"console: {m.text}") if m.type == "error" and "favicon" not in m.text else None)
        pg.goto(live + "/login")
        pg.fill("input[name=email]", "admin@alpha.example")
        pg.fill("input[name=password]", "Passw0rd!Strong")
        pg.click("button[type=submit]")
        pg.wait_for_load_state("networkidle")
        pg.base = live
        yield pg
        browser.close()


PAGES = [("/", "Centro de comando"), ("/flow", "Fluxo: do equipamento ao patch aplicado"), ("/onboarding", "Adicionar equipamento"), ("/sla", "Cumprimento de SLA"),
         ("/windows", "Períodos de congelação"), ("/patches/advisories", "Problema conhecido X"), ("/ansible", "Motor Ansible"), ("/integrations/omxvuln/diagnose", "Ligação ao OMXVuln")]


def test_pages_show_their_content_without_js_errors(page):
    SHOTS.mkdir(parents=True, exist_ok=True)
    for path, text in PAGES:
        before = len(page.errors)
        page.goto(page.base + path)
        page.wait_for_load_state("networkidle")
        page.errors[before:] = [f"[{path}] {e}" for e in page.errors[before:]]
        assert text.lower() in page.locator("main, .content, body").first.inner_text().lower(), (path, text)
        assert page.title().strip() and len(page.title()) < 120, (path, page.title())
        page.screenshot(path=str(SHOTS / ((path.strip("/").replace("/", "_") or "inicio") + ".png")), full_page=True)
    assert not page.errors, page.errors


def test_grouped_menu_opens_on_hover_and_links_work(page):
    page.goto(page.base + "/")
    group = page.locator("nav.main .dd", has_text="Gestão de patches").first
    menu = group.locator(".menu")
    assert not menu.is_visible()
    group.hover()
    assert menu.is_visible() and "Janelas e anéis" in menu.inner_text()
    menu.get_by_text("Janelas e anéis").click()
    page.wait_for_load_state("networkidle")
    assert "/rings" in page.url
    assert page.locator("nav.main > a").first.inner_text().strip() == "Centro de comando"
    assert not page.errors, page.errors


def test_onboarding_form_reports_connection_failure_in_the_browser(page):
    page.goto(page.base + "/onboarding")
    page.fill("#host", "127.0.0.1")
    page.fill("#username", "x")
    page.fill("#password", "y")
    page.fill("#port", "1")
    page.click("text=Adicionar e testar")
    page.wait_for_load_state("networkidle")
    body = page.locator("main, .content, body").first.inner_text()
    assert "a ligação falhou" in body.lower() and "passo" in body.lower(), body[-900:]
    assert shutil.which("true") is not None

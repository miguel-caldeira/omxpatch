"""Fumo da interface sem navegador: todas as páginas com dados abrem, têm título e corpo próprios e não mostram erros de modelo.
Apanha defeitos como conteúdo dentro do <title> ou variáveis que escondem macros, que os testes de «a página abre» não veem."""
from __future__ import annotations

import re

import pytest

from omxpatch.extensions import db
from omxpatch.models import BlackoutPeriod, Patch, PatchAdvisory, Task, utcnow
from tests.conftest import make_asset

BAD = ("Traceback", "Undefined", "{{", "{%", "jinja2.", "UndefinedError", "TemplateSyntaxError", "&lt;div")


def _seed(tenant):
    from datetime import date, timedelta
    a = make_asset(tenant, "ui-srv")
    a.connection = "ansible"
    db.session.add(Patch(tenant_id=tenant.id, patch_uid="KB900100", title="Cumulativa", os_family="windows"))
    db.session.add(BlackoutPeriod(tenant_id=tenant.id, name="Fecho de contas", start_date=date.today() + timedelta(days=3), end_date=date.today() + timedelta(days=9)))
    db.session.add(PatchAdvisory(tenant_id=tenant.id, patch_uid="KB900100", title="Problema conhecido X", severity="high"))
    db.session.add(Task(tenant_id=tenant.id, type="inventory", asset_id=a.id, mode="ansible", status="failed", payload="{}", output="Falha de teste", finished_at=utcnow()))
    db.session.commit()


# (caminho, texto que tem de estar no CORPO, não só no título)
PAGES = [("/", "Centro de comando"), ("/executive", "Painel executivo"), ("/sla", "Cumprimento de SLA"), ("/compliance", "onformidade"), ("/assets", "Ativos"),
         ("/flow", "Fluxo: do equipamento ao patch aplicado"), ("/onboarding", "Adicionar equipamento"), ("/agents", "Agentes"), ("/baseline", "inha de base"),
         ("/exposures", "xposi"), ("/intel", "ntelig"), ("/signals", "inais"), ("/advisor", "IA"), ("/patches", "Repositório de patches"),
         ("/patches/advisories", "Problema conhecido X"), ("/updates", "tualiza"), ("/campaigns", "ampanhas"), ("/rings", "néis"),
         ("/windows", "Fecho de contas"), ("/plans", "lano"), ("/controls", "ontrolos"), ("/ansible", "Motor Ansible"), ("/autonomous", "utónomo"),
         ("/validations", "alida"), ("/simulations", "imula"), ("/integrations", "Integrações"), ("/integrations/omxvuln/diagnose", "Ligação ao OMXVuln"),
         ("/users", "tilizadores")]


@pytest.mark.parametrize("path,text", PAGES)
def test_page_renders_with_its_own_title_and_body(app, tenant, alpha_admin, path, text):
    _seed(tenant)
    r = alpha_admin.get(path)
    assert r.status_code in (200, 302), (path, r.status_code)
    if r.status_code == 302:
        return                                                          # redirecionamentos legítimos (ex.: página sem dados)
    html = r.data.decode()
    assert not any(b in html for b in BAD), (path, [b for b in BAD if b in html])
    m = re.search(r"<title>(.*?)</title>", html, re.S)
    assert m and 0 < len(m.group(1).strip()) < 120 and "<" not in m.group(1) and "\n" not in m.group(1).strip(), (path, (m.group(1)[:200] if m else None))
    body = html.split("</title>", 1)[1]
    assert text in body, (path, "texto esperado não está no corpo da página")
    assert "<h1" in body or "<h2" in body, path
    assert len(re.findall(r'<div class="dd">', body)) == 7, "menu agrupado incompleto"


def test_every_parameterless_get_route_renders_without_errors(app, tenant, alpha_admin):
    """Descobre as rotas GET sem parâmetros e exige que nenhuma dê erro de servidor."""
    _seed(tenant)
    skip = ("/static", "/logout", "/api/", "/agent/", "/healthz", "/metrics", "/branding", "/system/", "/backup", "/download", ".json", ".csv", "/uninstall", "/script", "/export", "/login", "/mfa")
    seen = 0
    for rule in app.url_map.iter_rules():
        if "GET" not in rule.methods or rule.arguments or any(x in rule.rule for x in skip):
            continue
        r = alpha_admin.get(rule.rule)
        assert r.status_code < 500, (rule.rule, r.status_code)
        if r.status_code == 200 and "text/html" in r.headers.get("Content-Type", ""):
            assert not any(b in r.data.decode() for b in BAD), rule.rule
        seen += 1
    assert seen >= 25


def test_superadmin_pages_and_role_filtering(app, tenant, client):
    client.login("root@omx.example")
    for path in ("/tenants", "/system", "/users"):
        r = client.get(path)
        assert r.status_code in (200, 302) and b"Traceback" not in r.data, path
    client.post("/logout")
    client.login("user@alpha.example")
    html = client.get("/").data.decode()
    assert "Administração" not in html and "Gestão de patches" in html

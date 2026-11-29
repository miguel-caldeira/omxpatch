"""Ligação ao OMXVuln: recolha automática com estado visível, diagnóstico passo a passo e menu agrupado."""
from __future__ import annotations

import pytest
import requests

from omxpatch.connectors import omxvuln, store
from omxpatch.extensions import db
from omxpatch.models import Exposure
from tests.test_connectors import FINDINGS, Resp, http  # noqa: F401  (fixture)


@pytest.fixture()
def vuln(app, tenant, http):  # noqa: F811
    store.save(tenant.id, "omxvuln", "https://omxvuln.example", "", {"token": "TK"}, {"tenant_id": "5"}, True)
    db.session.commit()
    http.routes[("GET", "/api/v1/findings")] = Resp(FINDINGS)
    http.routes[("GET", "/api/v1/assets")] = Resp([])
    return http


def test_auto_sync_records_success_and_failure(app, tenant, vuln):
    rep = omxvuln.auto_sync(tenant)
    st = omxvuln.status(tenant.id)
    assert rep["new_exposures"] == 2 and st["ok"] is True and st["failures"] == 0 and st["last_ok_at"] and "findings" in st["detail"]
    assert Exposure.query.filter_by(source="omxvuln").count() == 2
    vuln.routes[("GET", "/api/v1/findings")] = Resp({}, 401)                        # token revogado no OMXVuln
    assert omxvuln.auto_sync(tenant) is None
    omxvuln.auto_sync(tenant)
    st = omxvuln.status(tenant.id)
    assert st["ok"] is False and st["failures"] == 2 and "Token" in st["detail"]
    assert st["last_ok_at"]                                                           # o último sucesso mantém-se
    assert Exposure.query.filter_by(source="omxvuln", status="open").count() == 2    # uma falha nunca fecha exposições
    vuln.routes[("GET", "/api/v1/findings")] = Resp(FINDINGS)
    omxvuln.auto_sync(tenant)
    assert omxvuln.status(tenant.id)["failures"] == 0


def test_status_works_for_file_configured_connector_and_unconfigured(app, tenant, http):  # noqa: F811
    assert omxvuln.auto_sync(tenant) is None and omxvuln.status(tenant.id) == {}
    app.config.update(OMXVULN_URL="https://global.example", OMXVULN_TOKEN="G")
    http.routes[("GET", "/api/v1/findings")] = Resp({"items": FINDINGS})           # resposta embrulhada
    http.routes[("GET", "/api/v1/assets")] = Resp({"items": []})
    assert omxvuln.auto_sync(tenant)["new_exposures"] == 2
    assert omxvuln.status(tenant.id)["ok"] is True


def test_explain_messages():
    r = requests.Response()
    r.status_code = 403
    assert "permissão" in omxvuln.explain(requests.HTTPError(response=r))
    assert "certificado" in omxvuln.explain(requests.exceptions.SSLError("bad")).lower()
    assert "Sem ligação" in omxvuln.explain(requests.exceptions.ConnectionError("x"))
    msg = omxvuln.explain(requests.exceptions.ConnectionError("HTTPSConnectionPool(host='omxvuln.corp', port=443): Max retries (Caused by ProxyError('Unable to connect'))"))
    assert "omxvuln.corp" in msg and "Caused by" not in msg and len(msg) < 160


def test_diagnose_steps_and_page(app, tenant, alpha_admin, vuln, monkeypatch):
    import socket
    monkeypatch.setattr("omxpatch.security.check_outbound_url", lambda u, **k: u)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("10.1.1.1", 443))])
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: type("S", (), {"close": lambda s: None})())
    vuln.routes[("GET", "/api/v1/me")] = Resp({"email": "svc@omx"})
    c = store.effective(tenant.id, "omxvuln")
    res = omxvuln.diagnose(c)
    assert res["ok"] and [s["name"] for s in res["steps"]][:4] == ["URL de destino", "Resolução do nome", "Porta 443", "Autenticação (token)"] and all(s["ok"] for s in res["steps"])
    vuln.routes[("GET", "/api/v1/me")] = Resp({}, 401)
    res = omxvuln.diagnose(c)
    bad = [s for s in res["steps"] if not s["ok"]]
    assert not res["ok"] and bad[0]["name"] == "Autenticação (token)" and "401" in bad[0]["hint"] and res["steps"][-1] is bad[0]   # pára no 1.º problema
    page = alpha_admin.get("/integrations/omxvuln/diagnose").data.decode()
    assert "Recolha automática" in page and "Testar agora" in page
    assert "ainda sem tentativas" in page
    omxvuln.record_status(tenant.id, True, "42 ativos, 118 findings")
    db.session.commit()
    page = alpha_admin.get("/integrations/omxvuln/diagnose").data.decode()
    assert "ainda sem tentativas" not in page and "42 ativos, 118 findings" in page and "OK —" in page
    page = alpha_admin.post("/integrations/omxvuln/diagnose").data.decode()
    assert "há problemas" in page and "Token de API recusado" in page
    assert omxvuln.status(tenant.id)["ok"] is False


def test_command_center_health_shows_sync_status(app, tenant, vuln):
    from omxpatch.engine import command_center
    omxvuln.auto_sync(tenant)
    from tests.conftest import login_as  # noqa: F401
    user = type("U", (), {"is_superadmin": False})()
    h = command_center._health(app, tenant, user)
    v = next(c for c in h["connectors"] if c["label"] == "OMXVuln")
    assert v["configured"] and v["ok"] is True and v["last"] is not None and v["failures"] == 0


def test_menu_is_grouped_and_role_aware(app, alpha_admin, alpha_user):
    page = alpha_admin.get("/").data.decode()
    import re
    nav = re.search(r'<nav class="main">(.*?)</nav>', page, re.S).group(1)
    tops = re.findall(r'<div class="dd"><a [^>]*>([^<]+)</a>|<nav|<a href="[^"]*" class="[^"]*">([^<]+)</a>(?=\s*<div class="dd">|\s*\n\s*\{)', nav)
    labels = re.findall(r'<div class="dd"><a [^>]*>([^<]+)</a>', nav)
    assert labels == ["Painéis", "Endpoints", "Exposição", "Gestão de patches", "Remediação", "Validação", "Administração"]
    assert len(re.findall(r'<nav class="main">\s*<a ', page)) == 1 and "Centro de comando" in nav
    for item in ("Executivo", "SLA e aging", "Conformidade", "Agentes", "Motor Ansible", "Integrações", "Utilizadores", "Organização"):
        assert f">{item}</a>" in nav
    assert ">Sistema</a>" not in nav and ">Tenants</a>" not in nav                       # só superadmin
    u = re.search(r'<nav class="main">(.*?)</nav>', alpha_user.get("/").data.decode(), re.S).group(1)
    assert "Administração" not in u and "Integrações" not in u and "Gestão de patches" in u         # utilizador sem papel de administração
    assert nav.count('class="dd"') == 7 and tops is not None

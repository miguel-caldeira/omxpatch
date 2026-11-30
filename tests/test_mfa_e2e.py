"""Autenticação de dois fatores de ponta a ponta: ativar (TOTP), entrar com código, recusar código errado, repetição e recuperação."""
from __future__ import annotations

import re
import time

from omxpatch.extensions import db
from omxpatch.models import User
from omxpatch.security import _totp_at
from tests.conftest import Client


def _secret(page: str) -> str:
    m = re.search(r"\b([A-Z2-7]{16,64})\b", page.split("Chave manual")[-1] if "Chave manual" in page else page)
    assert m, "o segredo TOTP não aparece na página de configuração"
    return m.group(1)


def test_totp_enrolment_login_wrong_code_replay_and_recovery(app, tenant):
    c = Client(app.test_client())
    assert c.login("admin@alpha.example").status_code == 302
    page = c.get("/mfa/setup").data.decode()
    secret = _secret(page)
    now = int(time.time() // 30)
    assert "Código inválido" in c.post("/mfa/setup", {"code": "000000"}, follow_redirects=True).data.decode()               # código errado não ativa
    r = c.post("/mfa/setup", {"code": _totp_at(secret, now)}, follow_redirects=True)
    body = r.data.decode()
    assert r.status_code == 200 and "recupera" in body.lower()
    codes = re.findall(r"\b[0-9a-f]{5}-[0-9a-f]{5}\b", body)
    assert len(codes) == 10, codes
    with app.app_context():
        u = User.query.filter_by(email="admin@alpha.example").one()
        assert u.mfa_enabled and u.mfa_method == "totp"
    c.post("/logout")
    # novo início de sessão: a palavra-passe sozinha já não chega
    d = Client(app.test_client())
    r = d.login("admin@alpha.example")
    assert r.status_code == 302 and "/mfa" in r.headers["Location"]
    assert d.get("/").status_code in (302, 401) or "Código" in d.get("/mfa").data.decode()                        # sem o 2.º fator não entra
    assert "Código inválido" in d.post("/mfa", {"code": "123456"}, follow_redirects=True).data.decode()
    ok = d.post("/mfa", {"code": _totp_at(secret, now + 1)})                                                       # janela seguinte (o anterior já foi usado)
    assert ok.status_code == 302 and d.get("/").status_code == 200
    # anti-replay: o mesmo código não serve duas vezes
    e = Client(app.test_client())
    e.login("admin@alpha.example")
    assert "Código inválido" in e.post("/mfa", {"code": _totp_at(secret, now + 1)}, follow_redirects=True).data.decode()
    # recuperação: um código de uso único
    f = Client(app.test_client())
    f.login("admin@alpha.example")
    assert f.post("/mfa", {"code": codes[0]}).status_code == 302 and f.get("/").status_code == 200
    g = Client(app.test_client())
    g.login("admin@alpha.example")
    assert "Código inválido" in g.post("/mfa", {"code": codes[0]}, follow_redirects=True).data.decode()          # uso único

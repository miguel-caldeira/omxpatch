"""Catálogo de terceiros sincronizado dos fabricantes: parsers dos feeds, cruzamento com o inventário, descarga e interface."""
from __future__ import annotations

import json

from omxpatch.engine import catalog, updates
from omxpatch.extensions import db
from omxpatch.models import AssetSoftware, AvailableUpdate, CatalogProduct, Patch
from tests.test_native_inventory import _asset

SHA = "a" * 64
NODE = [{"version": "v27.0.0-alpha.0.2.0", "date": "2026-11-25", "files": ["win-x64-msi"], "lts": False, "security": False},
        {"version": "v24.11.1", "date": "2026-11-12", "files": ["win-x64-msi", "linux-x64"], "lts": "Krypton", "security": True},
        {"version": "v22.20.0", "date": "2026-09-01", "files": ["win-x64-msi"], "lts": "Jod", "security": False}]
FEEDS = {
    "https://versionhistory.googleapis.com/v1/chrome/platforms/win64/channels/stable/versions?pageSize=1": {"versions": [{"name": "x", "version": "159.0.8154.34"}], "nextPageToken": "1"},
    "https://edgeupdates.microsoft.com/api/products": [{"Product": "Beta", "Releases": []}, {"Product": "Stable", "Releases": [
        {"Platform": "Windows", "Architecture": "x64", "ProductVersion": "130.0.1.0", "Artifacts": [{"ArtifactName": "msi", "Location": "https://msedge.sf.dl.delivery.mp.microsoft.com/old.msi", "Hash": "b" * 64, "HashAlgorithm": "SHA256"}]},
        {"Platform": "Windows", "Architecture": "x64", "ProductVersion": "131.0.2.0", "Artifacts": [{"ArtifactName": "msi", "Location": "https://msedge.sf.dl.delivery.mp.microsoft.com/new.msi", "Hash": SHA.upper(), "HashAlgorithm": "SHA256"}]},
        {"Platform": "Linux", "Architecture": "x64", "ProductVersion": "999.0", "Artifacts": []}]}],
    "https://product-details.mozilla.org/1.0/firefox_versions.json": {"LATEST_FIREFOX_VERSION": "140.0.1"},
    "https://nodejs.org/dist/index.json": NODE,
    "https://api.github.com/repos/ip7z/7zip/releases/latest": {"tag_name": "24.09", "published_at": "2026-11-01T10:00:00Z", "assets": [
        {"name": "7z2409-arm64.exe", "browser_download_url": "https://github.com/x/arm.exe"},
        {"name": "7z2409-x64.exe", "browser_download_url": "https://github.com/ip7z/7zip/releases/download/24.09/7z2409-x64.exe", "digest": "sha256:" + SHA}]},
    "https://api.github.com/repos/notepad-plus-plus/notepad-plus-plus/releases/latest": {"tag_name": "v8.7.1", "assets": [{"name": "npp.8.7.1.Installer.x64.exe", "browser_download_url": "https://github.com/n/npp.exe"}]},
    "https://api.github.com/repos/git-for-windows/git/releases/latest": {"tag_name": "v2.47.0.windows.1", "assets": [{"name": "Git-2.47.0-64-bit.exe", "browser_download_url": "https://github.com/g/Git.exe"}]},
}
SHASUMS = f"{SHA}  node-v24.11.1-x64.msi\n{'c' * 64}  node-v24.11.1-x86.msi\n"


class FakeFetcher(catalog.Fetcher):
    def __init__(self, feeds=None, fail=()):
        self.feeds, self.fail, self.calls = feeds or FEEDS, set(fail), []

    def get(self, url):
        self.calls.append(url)
        if any(f in url for f in self.fail):
            raise OSError("proxy bloqueado")
        if url.endswith("SHASUMS256.txt"):
            return SHASUMS.encode()
        return json.dumps(self.feeds[url]).encode()


def test_every_feed_parser(app):
    with app.app_context():
        res = catalog.sync_feeds(FakeFetcher())
        assert res["ok"] == 7 and res["failed"] == 0, res
        p = {r.key: r for r in CatalogProduct.query}
        assert p["chrome"].latest_version == "159.0.8154.34" and p["chrome"].download_url.endswith("googlechromestandaloneenterprise64.msi") and not p["chrome"].sha256
        assert p["edge"].latest_version == "131.0.2.0" and p["edge"].sha256 == SHA and p["edge"].download_url.endswith("new.msi")
        assert p["firefox"].latest_version == "140.0.1" and "Firefox%20Setup%20140.0.1.msi" in p["firefox"].download_url
        assert p["nodejs"].latest_version == "24.11.1" and p["nodejs"].sha256 == SHA and p["nodejs"].severity == "high"       # LTS mais recente, SHA do SHASUMS, security → high
        assert p["7zip"].latest_version == "24.09" and p["7zip"].sha256 == SHA and p["7zip"].download_url.endswith("7z2409-x64.exe") and p["7zip"].released_at.year == 2026
        assert p["notepadpp"].latest_version == "8.7.1" and p["notepadpp"].installer == "exe"
        assert p["git"].latest_version == "2.47.0" and p["git"].silent_args == "/VERYSILENT /NORESTART"


def test_one_failing_vendor_does_not_stop_the_others_and_is_reported(app):
    with app.app_context():
        res = catalog.sync_feeds(FakeFetcher(fail=["mozilla"]))
        assert res["ok"] == 6 and res["failed"] == 1 and "OSError" in res["errors"]["firefox"]
        row = CatalogProduct.query.filter_by(key="firefox").one()
        assert row.last_error and not row.latest_version
        catalog.sync_feeds(FakeFetcher())
        assert CatalogProduct.query.filter_by(key="firefox").one().last_error == ""                # recupera sozinho


def test_rejects_unsafe_feed_data(app):
    with app.app_context():
        bad = dict(FEEDS)
        bad["https://product-details.mozilla.org/1.0/firefox_versions.json"] = {"LATEST_FIREFOX_VERSION": "1; rm -rf /"}
        res = catalog.sync_feeds(FakeFetcher(bad), only=["firefox"])
        assert res["failed"] == 1 and "versão inválida" in res["errors"]["firefox"]
        bad["https://api.github.com/repos/ip7z/7zip/releases/latest"] = {"tag_name": "1", "assets": [{"name": "7z1-x64.exe", "browser_download_url": "http://insecure/7z.exe"}]}
        assert "HTTPS" in catalog.sync_feeds(FakeFetcher(bad), only=["7zip"])["errors"]["7zip"]


def test_apply_creates_updates_only_for_outdated_windows_assets(app, tenant):
    with app.app_context():
        old, cur, lin = _asset(tenant, "w-old", ip="10.7.0.1"), _asset(tenant, "w-cur", ip="10.7.0.2"), _asset(tenant, "l1", ip="10.7.0.3")
        for a in (old, cur):
            a.os_family = "windows"
        lin.os_family = "linux"
        for a, name, ver in [(old, "Google Chrome", "150.0.1.0"), (old, "Node.js", "22.1.0"), (old, "7-Zip 24.09 (x64)", "24.09"),
                             (cur, "Google Chrome", "159.0.8154.34"), (lin, "Google Chrome", "100.0")]:
            db.session.add(AssetSoftware(tenant_id=tenant.id, asset_id=a.id, name=name, version=ver))
        db.session.flush()
        res = catalog.sync_tenant(tenant, FakeFetcher())
        assert res["outdated"] == 2 and res["current"] == 2, res                           # Chrome + Node na antiga; 7-Zip e Chrome atuais
        rows = {(r.asset_id, r.uid): r for r in AvailableUpdate.query.filter_by(source="catalog")}
        assert set(rows) == {(old.id, "chrome"), (old.id, "nodejs")}
        au = rows[(old.id, "nodejs")]
        assert au.current_version == "22.1.0" and au.new_version == "24.11.1" and au.installer == "msi" and au.sha256 == SHA and au.patch_id
        patch = db.session.get(Patch, au.patch_id)
        assert patch.source == "catalog" and patch.vendor == "OpenJS" and patch.os_family == "windows" and patch.severity == "high"
        assert catalog.affected(tenant) == {"chrome": 1, "nodejs": 1}
        catalog.apply(tenant)                                                                # idempotente
        assert AvailableUpdate.query.filter_by(source="catalog").count() == 2 and Patch.query.filter_by(source="catalog").count() == 2
        db.session.query(AssetSoftware).filter_by(asset_id=old.id, name="Google Chrome").update({"version": "159.0.8154.34"})       # o agente passou a reportar a versão nova
        catalog.apply(tenant)
        assert AvailableUpdate.query.filter_by(asset_id=old.id, uid="chrome").one().status == "installed"
        assert catalog.affected(tenant) == {"nodejs": 1}


def test_vendor_catalog_is_downloadable_without_published_hash_but_only_over_https(app, tenant):
    with app.app_context():
        a = _asset(tenant, "w9", ip="10.7.0.9")
        a.os_family = "windows"
        db.session.add(AssetSoftware(tenant_id=tenant.id, asset_id=a.id, name="Google Chrome", version="1.0"))
        db.session.flush()
        catalog.sync_tenant(tenant, FakeFetcher())
        p = Patch.query.filter_by(source="catalog").one()
        assert not p.sha256 and updates._eligible(p) == ""                                  # hash registado na 1.ª descarga
        p.download_url = "http://dl.google.com/x.msi"
        assert "HTTPS" in updates._eligible(p)
        other = Patch(tenant_id=tenant.id, patch_uid="x", download_url="https://e/x.msi", source="discovery")
        assert "SHA-256" in updates._eligible(other)                                        # origens de agentes continuam a exigir hash


def test_catalog_page_sync_and_toggle(app, tenant, alpha_admin, monkeypatch):
    monkeypatch.setattr(catalog, "Fetcher", FakeFetcher)
    page = alpha_admin.get("/catalog")
    assert page.status_code == 200 and "Catálogo de patches suportados" in page.get_data(as_text=True)
    r = alpha_admin.post("/catalog/sync", follow_redirects=True).get_data(as_text=True)
    assert "7 produto(s) lidos dos fabricantes" in r and "Google Chrome" in r and "159.0.8154.34" in r
    with app.app_context():
        pid = CatalogProduct.query.filter_by(key="git").one().id
    assert alpha_admin.post(f"/catalog/{pid}/toggle").status_code == 302
    with app.app_context():
        assert CatalogProduct.query.get(pid).enabled is False
        assert catalog.sync_feeds(FakeFetcher())["ok"] == 6                                  # desativado: não sincroniza

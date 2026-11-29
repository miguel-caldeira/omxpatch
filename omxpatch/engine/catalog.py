"""Catálogo de patches de aplicações de terceiros, sincronizado **diretamente dos fabricantes** (Endpoint Central: «Supported Patches»).

    feed do fabricante (HTTPS, URL fixo no código) → ``CatalogProduct`` (última versão, ligação de transferência, SHA-256 se publicado)
      → cruzamento com o inventário (``AssetSoftware``) → ``AvailableUpdate`` (origem «catalog») + ``Patch`` no repositório
      → descarga central (uma vez) → políticas automáticas / campanhas (janelas, anéis, reinício).

Segurança: os URL dos feeds são constantes (não vêm de dados externos); cada pedido passa pela validação anti-SSRF e tem limite de tamanho;
um instalador sem SHA-256 publicado só é aceite porque a origem é o domínio do fabricante por HTTPS — o hash é então registado na primeira
descarga e passa a ser exigido nas seguintes. Só Windows nesta versão (Linux/macOS: o gestor de pacotes do SO)."""
from __future__ import annotations

import json
import re
from datetime import datetime
from urllib.parse import urlsplit

import requests

from ..extensions import db
from ..models import Asset, AssetSoftware, AvailableUpdate, CatalogProduct, Patch, Tenant, utcnow
from ..security import check_outbound_url
from . import updates
from .versions import compare

MAX_BYTES = 8 * 1024 * 1024
UA = {"User-Agent": "OMXPatch-catalog/1"}


class Fetcher:
    """Acesso HTTP aos feeds (substituível nos testes)."""

    def get(self, url: str) -> bytes:
        check_outbound_url(url, require_https=True)
        r = requests.get(url, timeout=(10, 30), headers=UA, stream=True, allow_redirects=False)
        if r.status_code in (301, 302, 307, 308) and r.headers.get("Location"):
            raise ValueError(f"redirecionamento inesperado para {urlsplit(r.headers['Location']).netloc}")
        r.raise_for_status()
        data = r.raw.read(MAX_BYTES + 1, decode_content=True)
        r.close()
        if len(data) > MAX_BYTES:
            raise ValueError("resposta do feed acima do limite")
        return data

    def json(self, url: str):
        return json.loads(self.get(url).decode("utf-8", "replace"))

    def text(self, url: str) -> str:
        return self.get(url).decode("utf-8", "replace")


def _norm(v: str) -> str:
    v = str(v or "").strip().lstrip("vV")
    return re.sub(r"\.windows\.\d+$", "", v)


def _sha(v) -> str:
    v = str(v or "").lower().replace("sha256:", "").strip()
    return v if re.fullmatch(r"[0-9a-f]{64}", v) else ""


# ------------------------------------------------------------------ feeds (um por fabricante/produto)


def _chrome(f: Fetcher) -> dict:
    d = f.json("https://versionhistory.googleapis.com/v1/chrome/platforms/win64/channels/stable/versions?pageSize=1")
    return {"version": d["versions"][0]["version"], "download_url": "https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi"}


def _edge(f: Fetcher) -> dict:
    for prod in f.json("https://edgeupdates.microsoft.com/api/products"):
        if prod.get("Product") != "Stable":
            continue
        rels = [r for r in prod.get("Releases", []) if r.get("Platform") == "Windows" and r.get("Architecture") == "x64" and r.get("ProductVersion")]
        rels.sort(key=lambda r: [int(x) if x.isdigit() else 0 for x in r["ProductVersion"].split(".")], reverse=True)
        for r in rels:
            for a in r.get("Artifacts", []):
                if a.get("ArtifactName") == "msi":
                    return {"version": r["ProductVersion"], "download_url": a["Location"], "sha256": a.get("Hash") if a.get("HashAlgorithm") == "SHA256" else ""}
    raise ValueError("o feed do Edge não tem MSI x64 estável")


def _firefox(f: Fetcher) -> dict:
    v = f.json("https://product-details.mozilla.org/1.0/firefox_versions.json")["LATEST_FIREFOX_VERSION"]
    return {"version": v, "download_url": f"https://releases.mozilla.org/pub/firefox/releases/{v}/win64/en-US/Firefox%20Setup%20{v}.msi"}


def _node(f: Fetcher) -> dict:
    rows = [r for r in f.json("https://nodejs.org/dist/index.json") if r.get("lts") and "win-x64-msi" in (r.get("files") or [])]
    if not rows:
        raise ValueError("sem versão LTS com MSI x64")
    r = rows[0]
    v = r["version"]
    name = f"node-{v}-x64.msi"
    sha = ""
    try:
        for line in f.text(f"https://nodejs.org/dist/{v}/SHASUMS256.txt").splitlines():
            h, _, n = line.partition("  ")
            if n.strip() == name:
                sha = h.strip()
    except Exception:  # noqa: BLE001 - sem SHASUMS usa-se o hash da 1.ª descarga
        sha = ""
    return {"version": v.lstrip("v"), "download_url": f"https://nodejs.org/dist/{v}/{name}", "sha256": sha, "released_at": r.get("date"), "security": bool(r.get("security"))}


def _github(repo: str, pattern: str):
    def run(f: Fetcher) -> dict:
        rel = f.json(f"https://api.github.com/repos/{repo}/releases/latest")
        for a in rel.get("assets", []):
            if re.search(pattern, a.get("name", ""), re.I):
                return {"version": _norm(rel.get("tag_name", "")), "download_url": a["browser_download_url"], "sha256": _sha(a.get("digest")),
                        "released_at": rel.get("published_at")}
        raise ValueError(f"a última versão de {repo} não tem o instalador esperado")
    return run


FEEDS: dict[str, dict] = {
    "chrome": {"vendor": "Google", "name": "Google Chrome", "match": r"^google chrome( |$)", "fn": _chrome, "installer": "msi", "silent": "/qn /norestart", "severity": "high"},
    "edge": {"vendor": "Microsoft", "name": "Microsoft Edge", "match": r"^microsoft edge( |$)(?!.*webview)", "fn": _edge, "installer": "msi", "silent": "/qn /norestart", "severity": "high"},
    "firefox": {"vendor": "Mozilla", "name": "Mozilla Firefox", "match": r"^mozilla firefox", "fn": _firefox, "installer": "msi", "silent": "/qn /norestart", "severity": "high"},
    "nodejs": {"vendor": "OpenJS", "name": "Node.js (LTS)", "match": r"^node\.?js", "fn": _node, "installer": "msi", "silent": "/qn /norestart", "severity": "medium"},
    "7zip": {"vendor": "Igor Pavlov", "name": "7-Zip", "match": r"^7-zip", "fn": _github("ip7z/7zip", r"^7z\d+-x64\.exe$"), "installer": "exe", "silent": "/S", "severity": "medium"},
    "notepadpp": {"vendor": "Notepad++", "name": "Notepad++", "match": r"^notepad\+\+", "fn": _github("notepad-plus-plus/notepad-plus-plus", r"Installer\.x64\.exe$"), "installer": "exe", "silent": "/S", "severity": "medium"},
    "git": {"vendor": "Git for Windows", "name": "Git for Windows", "match": r"^git( version)?( |$)", "fn": _github("git-for-windows/git", r"^Git-[\d.]+-64-bit\.exe$"), "installer": "exe",
            "silent": "/VERYSILENT /NORESTART", "severity": "medium"},
}


# ------------------------------------------------------------------ sincronização com os fabricantes


def sync_feeds(fetcher: Fetcher | None = None, now: datetime | None = None, only: list[str] | None = None) -> dict:
    """Atualiza os produtos do catálogo. Cada falha fica registada no produto (nunca interrompe os restantes)."""
    f, now = fetcher or Fetcher(), now or utcnow()
    out = {"ok": 0, "failed": 0, "errors": {}}
    for key, spec in FEEDS.items():
        if only and key not in only:
            continue
        row = CatalogProduct.query.filter_by(key=key).first()
        if row is None:
            row = CatalogProduct(key=key, enabled=True, vendor=spec["vendor"], name=spec["name"], os_family="windows", installer=spec["installer"], silent_args=spec["silent"], severity=spec["severity"])
            db.session.add(row)
        if not row.enabled:
            continue
        row.last_sync_at = now
        try:
            d = spec["fn"](f)
            ver = _norm(d["version"])
            if not re.fullmatch(r"[0-9][0-9A-Za-z.\-+_]{0,59}", ver):
                raise ValueError(f"versão inválida «{ver}»")
            url = str(d["download_url"])
            if urlsplit(url).scheme != "https":
                raise ValueError("ligação de transferência sem HTTPS")
            if (row.latest_version != ver or row.download_url != url) and row.sha256 and not d.get("sha256"):
                row.sha256 = ""                                         # versão nova: o hash antigo já não vale
            row.latest_version, row.download_url, row.source_url = ver, url, spec["fn"].__name__.strip("_")
            if d.get("sha256"):
                row.sha256 = _sha(d["sha256"])
            if d.get("released_at"):
                try:
                    row.released_at = datetime.fromisoformat(str(d["released_at"]).replace("Z", "+00:00")).replace(tzinfo=None)
                except ValueError:
                    pass
            if d.get("security"):
                row.severity = "high"
            row.last_ok_at, row.last_error = now, ""
            out["ok"] += 1
        except Exception as exc:  # noqa: BLE001
            row.last_error = f"{exc.__class__.__name__}: {exc}"[:400]
            out["failed"] += 1
            out["errors"][key] = row.last_error
    db.session.flush()
    return out


# ------------------------------------------------------------------ cruzamento com o inventário


def _installed(asset: Asset, rx) -> str:
    best = ""
    for s in AssetSoftware.query.filter_by(asset_id=asset.id):
        if s.version and rx.search((s.name or "").strip()) and (not best or compare(_norm(s.version), best) > 0):
            best = _norm(s.version)
    return best


def apply(tenant: Tenant, now: datetime | None = None) -> dict:
    """Cria/atualiza as atualizações «catalog» dos ativos Windows desta organização e liga-as ao repositório de patches."""
    now = now or utcnow()
    res = {"outdated": 0, "current": 0, "patches": 0}
    products = CatalogProduct.query.filter(CatalogProduct.enabled.is_(True), CatalogProduct.latest_version != "").all()
    assets = Asset.query.filter_by(tenant_id=tenant.id, os_family="windows").all()
    for pr in products:
        spec = FEEDS.get(pr.key)
        if spec is None:
            continue
        rx = re.compile(spec["match"], re.I)
        for a in assets:
            have = _installed(a, rx)
            au = AvailableUpdate.query.filter_by(tenant_id=tenant.id, asset_id=a.id, source="catalog", uid=pr.key).first()
            if not have:
                continue
            if compare(have, pr.latest_version) >= 0:
                res["current"] += 1
                if au is not None and au.status not in ("installed", "superseded"):
                    au.status, au.resolved_at = "installed", now
                continue
            c = updates._clean({"source": "catalog", "uid": pr.key, "name": pr.name, "title": f"{pr.name} {pr.latest_version}", "current_version": have,
                                "new_version": pr.latest_version, "severity": pr.severity, "category": "application", "installer": pr.installer, "package": pr.name,
                                "origin": pr.vendor, "download_url": pr.download_url, "sha256": pr.sha256, "silent_args": pr.silent_args}, "windows")
            if au is None:
                au = AvailableUpdate(tenant_id=tenant.id, asset_id=a.id, source="catalog", uid=pr.key, first_seen=now)
                db.session.add(au)
            elif au.status in ("installed", "superseded") or au.new_version != pr.latest_version:
                au.status, au.resolved_at, au.attempts, au.detail = "discovered", None, 0, ""
            for k in ("name", "title", "current_version", "new_version", "severity", "category", "installer", "package", "origin", "download_url", "sha256", "silent_args"):
                setattr(au, k, c[k])
            au.last_seen = now
            p = updates.ensure_patch(tenant, a, c)
            p.source, p.vendor, p.product, p.released_at = "catalog", pr.vendor, pr.name, pr.released_at or p.released_at
            db.session.flush()
            au.patch_id = p.id
            if p.local_file and au.status == "discovered":
                au.status = "downloaded"
            res["outdated"] += 1
    res["patches"] = Patch.query.filter_by(tenant_id=tenant.id, source="catalog").count()
    return res


def sync_tenant(tenant: Tenant, fetcher: Fetcher | None = None, hours: float = 12.0, now: datetime | None = None, force: bool = False) -> dict:
    """Atualiza os feeds se estiverem desatualizados (partilhados por todas as organizações) e cruza com o inventário da organização."""
    from datetime import timedelta
    now = now or utcnow()
    stale = force or not CatalogProduct.query.first() or any(
        p.enabled and (p.last_sync_at is None or now - p.last_sync_at >= timedelta(hours=hours)) for p in CatalogProduct.query)
    out = sync_feeds(fetcher, now) if stale else {"ok": 0, "failed": 0, "errors": {}, "cached": True}
    out.update(apply(tenant, now))
    return out


def affected(tenant: Tenant) -> dict[str, int]:
    rows = AvailableUpdate.query.filter(AvailableUpdate.tenant_id == tenant.id, AvailableUpdate.source == "catalog",
                                        AvailableUpdate.status.notin_(("installed", "superseded"))).all()
    out: dict[str, int] = {}
    for r in rows:
        out[r.uid] = out.get(r.uid, 0) + 1
    return out

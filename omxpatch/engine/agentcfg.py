"""Definições de ligação dos agentes (servidor, porta, certificado) e diagnóstico do «certificado não reconhecido».

Os agentes confiam no servidor por **impressão digital (SHA-256) fixada**, não por uma AC: por isso um certificado novo só é «reconhecido»
se a sua impressão digital for publicada antes de ser usado. A rotação é feita em dois passos — preparar o certificado seguinte (os agentes
passam a conhecer ambas as impressões digitais no contacto seguinte) e promovê-lo depois de os agentes o terem recebido."""
from __future__ import annotations

import hashlib
import ipaddress
import os
import socket
import ssl
import time
from urllib.parse import urlsplit

from .. import tls
from cryptography import x509
from cryptography.hazmat.primitives import serialization


def urls(cfg) -> list[str]:
    raw = str(cfg.get("AGENT_SERVER_URLS") or "").strip() or str(cfg.get("AGENT_BASE_URL") or "")
    return [u.strip().rstrip("/") for u in raw.split(",") if u.strip()]


def san_problems(cfg, info: dict) -> list[str]:
    """Nomes/IPs dos endereços dos agentes que NÃO estão no certificado (causa típica de «certificado não reconhecido»)."""
    out = []
    names = {d.lower() for d in info.get("dns", [])}
    ips = set(info.get("ips", []))
    for u in urls(cfg):
        host = (urlsplit(u).hostname or "").strip("[]")
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
            if host not in ips:
                out.append(f"o IP {host} não consta no certificado")
        except ValueError:
            if host.lower() not in names:
                out.append(f"o nome {host} não consta no certificado")
    return out


def view(cfg) -> dict:
    cert, _key, managed = tls.paths(cfg, "agent")
    cur = tls.info(cert) if cert.is_file() else None
    ncert, _nk = tls.next_paths(cfg, "agent")
    nxt = tls.info(ncert) if ncert.is_file() else None
    return {"urls": urls(cfg), "base_url": cfg.get("AGENT_BASE_URL"), "port": int(cfg.get("AGENT_PORT") or 4444), "ip": cfg.get("AGENT_SERVER_IP") or "",
            "tls": bool(cfg.get("TLS_ENABLED")), "managed": managed, "cert": cur, "next": nxt, "pins": tls.agent_pins(cfg) if cfg.get("TLS_ENABLED") else [],
            "problems": san_problems(cfg, cur) if cur else []}


def probe(url: str, expected: list[str], timeout: float = 6.0) -> dict:
    """Liga-se ao URL a partir do servidor, apresenta o certificado recebido e compara com as impressões digitais publicadas aos agentes."""
    u = urlsplit(url)
    host, port = u.hostname or "", u.port or (443 if u.scheme == "https" else 80)
    steps = []
    try:
        s = socket.create_connection((host, port), timeout=timeout)
    except socket.timeout:
        return {"ok": False, "steps": [{"name": f"TCP {host}:{port}", "ok": False, "detail": "tempo excedido — firewall a descartar?"}]}
    except OSError as exc:
        return {"ok": False, "steps": [{"name": f"TCP {host}:{port}", "ok": False, "detail": str(exc)}]}
    steps.append({"name": f"TCP {host}:{port}", "ok": True, "detail": "porta aberta"})
    if u.scheme != "https":
        s.close()
        return {"ok": True, "steps": steps}
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        with ctx.wrap_socket(s, server_hostname=host) as ss:
            got = hashlib.sha256(ss.getpeercert(True)).hexdigest()
    except (OSError, ssl.SSLError) as exc:
        return {"ok": False, "steps": steps + [{"name": "TLS", "ok": False, "detail": str(exc)}]}
    want = [e.replace(":", "").lower() for e in expected]
    ok = got in want
    steps.append({"name": "Certificado apresentado", "ok": ok, "detail": ("reconhecido (impressão digital publicada aos agentes)" if ok else
                  f"NÃO RECONHECIDO: apresentado {got}; publicado {', '.join(want) or 'nenhum'}. Prepare/importe este certificado em «Certificado» ou corrija o URL.")})
    return {"ok": ok, "steps": steps, "sha256": got}


def prepare_next(cfg) -> dict:
    """Gera o certificado seguinte (com os nomes/IPs atuais). Os agentes recebem a nova impressão digital no contacto seguinte."""
    ncert, nkey = tls.next_paths(cfg, "agent")
    return tls.generate(cfg, ncert, nkey, "agent")


def import_next(cfg, cert_pem: bytes, key_pem: bytes) -> dict:
    """Importa um certificado próprio (PEM) como «seguinte». Valida o par chave/certificado e o prazo."""
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
        key = serialization.load_pem_private_key(key_pem, password=None)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"PEM inválido ou chave protegida por palavra-passe: {exc}") from exc
    pub = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)  # noqa: E731
    if pub(cert.public_key()) != pub(key.public_key()):
        raise ValueError("A chave privada não corresponde ao certificado")
    ncert, nkey = tls.next_paths(cfg, "agent")
    ncert.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(nkey), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ncert.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    info = tls.info(ncert)
    if info["days_left"] < 1:
        ncert.unlink(missing_ok=True)
        nkey.unlink(missing_ok=True)
        raise ValueError("O certificado já expirou")
    return info


def promote_now(cfg) -> bool:
    """Passa o certificado seguinte a atual (exige reinício do serviço). Os agentes já conhecem ambas as impressões digitais."""
    cert, key, managed = tls.paths(cfg, "agent")
    ncert, nkey = tls.next_paths(cfg, "agent")
    if not managed or not (ncert.is_file() and nkey.is_file()):
        return False
    os.replace(ncert, cert)
    os.replace(nkey, key)
    os.utime(cert, (time.time(), time.time()))
    return True


def commands(base_url: str, script_ps1: str = "omxpatch-install-<tenant>.ps1", script_sh: str = "omxpatch-install-<tenant>.sh") -> dict:
    host = urlsplit(base_url).hostname or "servidor"
    port = urlsplit(base_url).port or 4444
    return {"port": port, "host": host,
            "ps_local": f'powershell -NoProfile -ExecutionPolicy Bypass -File .\\{script_ps1}',
            "ps_remote": f'Invoke-Command -ComputerName POSTO01 -FilePath .\\{script_ps1}',
            "ps_test": f'Test-NetConnection {host} -Port {port}',
            "ssh_remote": f"ssh root@POSTO01 'sh -s' < {script_sh}",
            "ssh_test": f"ssh root@POSTO01 'nc -zv {host} {port}'"}

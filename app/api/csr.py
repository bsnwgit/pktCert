"""
CSR requests: a web server sends a CSR, an admin approves it, the server (or
the admin) collects the certificate.

Two routers, on purpose:

  public_router  /csr-submit/*  no login. What a server talks to.
  router         /api/csr/*     signed-in users: the queue and its settings.

The public side has no credential, so it is contained in other ways. A request
is accepted only from a subnet an admin has listed (none listed = nothing is
accepted), each address is limited per hour and in how many it can have waiting,
and nothing is ever signed until an admin approves. The private key never
leaves the server: pktCert only sees the CSR.

The address is the one the connection came from. X-Forwarded-For is not read
(any client can send it); uvicorn applies it itself only for a proxy on the
same machine.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import secrets
import socket
from pathlib import Path
from urllib.parse import urlsplit

import aiosqlite
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from app.api import certificates as certificates_api
from app.auth.throttle import client_address
from app.cert import x509_utils
from app.config import get_settings
from app.database import get_db
from app.dependencies import AdminUser, CurrentUser

log = logging.getLogger("pktcert.api.csr")

router = APIRouter()
public_router = APIRouter()

DEFAULT_MAX_PER_HOUR = 1
DEFAULT_MAX_PENDING = 1
_LIMIT_CEILING = 1000
_MAX_CSR_BYTES = 16 * 1024
_MAX_NAMES = 100
_CSR_CONTENT_TYPE = "application/pkcs10"
_HOSTNAME = re.compile(r"^(\*\.)?[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}))*\.?$")


# ── Settings ────────────────────────────────────────────────────────────────

async def _setting(db: aiosqlite.Connection, key: str):
    async with db.execute("SELECT value FROM settings WHERE key = ?", (key,)) as cur:
        row = await cur.fetchone()
    if not row or row[0] is None:
        return None
    try:
        return json.loads(row[0])
    except (ValueError, TypeError):
        return None


def _as_int(value, default: int) -> int:
    if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= _LIMIT_CEILING:
        return value
    return default


def detected_server_url() -> str:
    """This machine's own address, for servers to send to. Not taken from the
    browser's request: through pktHub that names pktHub, not pktCert."""
    settings = get_settings()
    ssl_dir = Path(settings.ssl_dir)
    scheme = "https" if (ssl_dir / "server.crt").exists() and (ssl_dir / "server.key").exists() else "http"
    host = settings.host
    if host in ("", "0.0.0.0", "::"):
        try:
            # Connecting a UDP socket sends nothing; it only picks the
            # outgoing interface. The target is a documentation address.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("192.0.2.1", 9))
                host = s.getsockname()[0]
        except OSError:
            host = socket.getfqdn()
    return f"{scheme}://{host}:{settings.port}"


async def load_config(db: aiosqlite.Connection) -> dict:
    subnets = await _setting(db, "csr_allowed_subnets")
    ca_id = await _setting(db, "csr_ca_id")
    template_id = await _setting(db, "csr_template_id")
    server_url = await _setting(db, "csr_server_url")
    server_url = server_url if isinstance(server_url, str) else ""
    return {
        "server_url": server_url,
        "submit_url": f"{server_url or detected_server_url()}/csr-submit",
        "allowed_subnets": [str(s) for s in subnets] if isinstance(subnets, list) else [],
        "ca_id": ca_id if isinstance(ca_id, int) else None,
        "template_id": template_id if isinstance(template_id, int) else None,
        "max_per_hour": _as_int(await _setting(db, "csr_max_per_hour"), DEFAULT_MAX_PER_HOUR),
        "max_pending": _as_int(await _setting(db, "csr_max_pending"), DEFAULT_MAX_PENDING),
    }


def address_allowed(address: str, subnets: list[str]) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    # A dual-stack listener reports an IPv4 caller as ::ffff:a.b.c.d.
    ip = getattr(ip, "ipv4_mapped", None) or ip
    for entry in subnets:
        try:
            if ip in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


async def _require_allowed(db: aiosqlite.Connection, request: Request) -> tuple[str, dict]:
    address = client_address(request)
    config = await load_config(db)
    if not address_allowed(address, config["allowed_subnets"]):
        log.warning(f"CSR endpoint refused {address}: not in an allowed subnet")
        raise HTTPException(403, "This address is not allowed to use the CSR endpoint")
    return address, config


# ── CSR inspection ──────────────────────────────────────────────────────────

def _valid_name(name: str) -> bool:
    if len(name) > 253:
        return False
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return bool(_HOSTNAME.match(name))


def inspect_csr(pem: str) -> dict:
    """Parse and vet a submitted CSR. Raises ValueError with a message safe to
    send back to the caller."""
    try:
        csr = x509_utils.csr_from_pem(pem)
        signature_ok = csr.is_signature_valid
        subject = csr.subject
        key = csr.public_key()
        try:
            san = list(csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
        except x509.ExtensionNotFound:
            san = []
    except Exception:
        raise ValueError("Not a readable PEM certificate signing request")
    if not signature_ok:
        raise ValueError("CSR signature is invalid")

    if isinstance(key, rsa.RSAPublicKey):
        if key.key_size < 2048:
            raise ValueError("RSA keys must be at least 2048 bits")
        algorithm, size = "rsa", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        if key.curve.key_size < 256:
            raise ValueError("EC keys must be at least 256 bits")
        algorithm, size = "ec", key.curve.key_size
    elif isinstance(key, ed25519.Ed25519PublicKey):
        algorithm, size = "ed25519", 256
    else:
        raise ValueError("Unsupported key type — use RSA, EC or Ed25519")

    # The signer copies the SAN across as written, so only the name types a web
    # server needs are let through.
    if any(not isinstance(n, (x509.DNSName, x509.IPAddress)) for n in san):
        raise ValueError("Only DNS names and IP addresses are accepted in the SAN")
    sans = [str(n.value) for n in san]
    cns = [str(a.value) for a in subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if len(cns) > 1:
        raise ValueError("Only one common name is accepted")
    names = cns + sans
    if not names:
        raise ValueError("The CSR names nothing — set a common name or a SAN")
    if len(names) > _MAX_NAMES:
        raise ValueError(f"Too many names (limit {_MAX_NAMES})")
    if not all(_valid_name(n) for n in names):
        raise ValueError("Every name must be a host name or an IP address")

    return {
        "common_name": cns[0] if cns else sans[0],
        "subject": subject.rfc4514_string()[:1000],
        "sans": sans,
        "key_algorithm": algorithm,
        "key_size": size,
    }


def _hash_ticket(ticket: str) -> str:
    return hashlib.sha256(ticket.encode()).hexdigest()


# ── Server-facing endpoints (no login) ──────────────────────────────────────

async def _read_body(request: Request) -> bytes:
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > _MAX_CSR_BYTES:
            raise HTTPException(413, "CSR is too large")
    return bytes(body)


@public_router.post("", status_code=202)
async def submit_csr(request: Request, db: aiosqlite.Connection = Depends(get_db)):
    address, config = await _require_allowed(db, request)

    # Insisting on this type means a web page cannot post here from a browser on
    # an allowed subnet: it is not one a cross-site form may send.
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type != _CSR_CONTENT_TYPE:
        raise HTTPException(415, f"Send the CSR with Content-Type: {_CSR_CONTENT_TYPE}")

    try:
        pem = (await _read_body(request)).decode("ascii")
        info = inspect_csr(pem)
    except UnicodeDecodeError:
        raise HTTPException(400, "Send the CSR as PEM text")
    except ValueError as e:
        raise HTTPException(400, str(e))

    ticket = secrets.token_urlsafe(32)
    # Counted and inserted in one statement, so requests arriving together
    # cannot all pass the check before any of them is recorded.
    cur = await db.execute(
        """INSERT INTO csr_requests
           (common_name, subject, sans_json, key_algorithm, key_size, csr_pem, source_ip, ticket_hash)
           SELECT ?, ?, ?, ?, ?, ?, ?, ?
           WHERE (SELECT COUNT(*) FROM csr_requests
                  WHERE source_ip = ? AND requested_at > datetime('now', '-1 hour')) < ?
             AND (SELECT COUNT(*) FROM csr_requests
                  WHERE source_ip = ? AND status = 'pending') < ?""",
        (info["common_name"], info["subject"], json.dumps(info["sans"]), info["key_algorithm"],
         info["key_size"], pem, address, _hash_ticket(ticket),
         address, config["max_per_hour"], address, config["max_pending"]),
    )
    if cur.rowcount != 1:
        await db.rollback()
        log.warning(f"CSR from {address} refused: over its request limit")
        raise HTTPException(
            429,
            f"Request limit reached for this address: {config['max_per_hour']} per hour, "
            f"{config['max_pending']} waiting for approval",
            headers={"Retry-After": "3600"},
        )
    request_id = cur.lastrowid
    await db.commit()
    log.info(f"CSR request {request_id} for '{info['common_name']}' received from {address}")
    return {
        "id": request_id,
        "status": "pending",
        "ticket": ticket,
        "collect_url": f"{str(request.base_url).rstrip('/')}/csr-submit/{ticket}",
    }


async def _full_chain(db: aiosqlite.Connection, leaf_pem: str, ca_id: int | None) -> str:
    """The leaf followed by every issuing CA — what a web server is configured
    with."""
    parts = [leaf_pem.strip()]
    seen: set[int] = set()
    while ca_id and ca_id not in seen:
        seen.add(ca_id)
        async with db.execute(
            "SELECT cert_pem, parent_ca_id FROM certificate_authorities WHERE id = ?", (ca_id,)
        ) as cur:
            ca = await cur.fetchone()
        if not ca:
            break
        parts.append(ca["cert_pem"].strip())
        ca_id = ca["parent_ca_id"]
    return "\n".join(parts) + "\n"


@public_router.get("/{ticket}")
async def collect_certificate(ticket: str, request: Request, db: aiosqlite.Connection = Depends(get_db)):
    """200 + PEM chain once approved, 202 while waiting, 403 if rejected."""
    address, _ = await _require_allowed(db, request)
    async with db.execute("SELECT * FROM csr_requests WHERE ticket_hash = ?", (_hash_ticket(ticket),)) as cur:
        row = await cur.fetchone()
    if not row:
        raise HTTPException(404, "Unknown ticket")
    if row["status"] == "pending":
        return JSONResponse(status_code=202, content={"status": "pending"})
    if row["status"] == "rejected":
        return JSONResponse(status_code=403, content={"status": "rejected"})

    async with db.execute("SELECT * FROM certificates WHERE id = ?", (row["certificate_id"],)) as cur:
        cert = await cur.fetchone()
    if not cert or cert["status"] == "revoked":
        raise HTTPException(410, "That certificate has been revoked or removed")
    await db.execute(
        "INSERT INTO cert_events (certificate_id, event_type, message) VALUES (?, 'downloaded', ?)",
        (cert["id"], f"chain collected by {address} with its CSR ticket"),
    )
    await db.commit()
    return PlainTextResponse(
        await _full_chain(db, cert["cert_pem"], cert["ca_id"]),
        media_type="application/x-pem-file",
    )


# ── Signed-in endpoints ─────────────────────────────────────────────────────

_REQUEST_SELECT = """
    SELECT r.*, c.status AS certificate_status, c.not_after AS certificate_not_after
    FROM csr_requests r LEFT JOIN certificates c ON c.id = r.certificate_id
"""


def _out(r) -> dict:
    return {
        "id": r["id"], "status": r["status"], "common_name": r["common_name"],
        "subject": r["subject"], "sans": json.loads(r["sans_json"] or "[]"),
        "key_algorithm": r["key_algorithm"], "key_size": r["key_size"],
        "source_ip": r["source_ip"], "requested_at": r["requested_at"],
        "decided_by": r["decided_by"], "decided_at": r["decided_at"],
        "decision_note": r["decision_note"], "certificate_id": r["certificate_id"],
        "certificate_status": r["certificate_status"],
        "certificate_not_after": r["certificate_not_after"],
    }


async def _fetch(db: aiosqlite.Connection, request_id: int) -> dict:
    async with db.execute(_REQUEST_SELECT + " WHERE r.id = ?", (request_id,)) as cur:
        return _out(await cur.fetchone())


@router.get("/requests")
async def list_requests(user: CurrentUser, db: aiosqlite.Connection = Depends(get_db)):
    async with db.execute(
        _REQUEST_SELECT + " ORDER BY (r.status = 'pending') DESC, r.requested_at DESC LIMIT 500"
    ) as cur:
        rows = await cur.fetchall()
    return [_out(r) for r in rows]


@router.get("/config")
async def get_config(user: CurrentUser, db: aiosqlite.Connection = Depends(get_db)):
    return await load_config(db)


class CsrConfig(BaseModel):
    allowed_subnets: list[str] = Field(default_factory=list, max_length=100)
    ca_id: int | None = None
    template_id: int | None = None
    max_per_hour: int = Field(default=DEFAULT_MAX_PER_HOUR, ge=1, le=_LIMIT_CEILING)
    max_pending: int = Field(default=DEFAULT_MAX_PENDING, ge=1, le=_LIMIT_CEILING)
    server_url: str = Field(default="", max_length=300)


def _clean_server_url(text: str) -> str:
    text = text.strip().rstrip("/")
    if not text:
        return ""
    parts = urlsplit(text)
    # It is shown inside a shell command, so only a plain scheme://host[:port].
    if parts.scheme not in ("http", "https") or parts.path or parts.query or parts.fragment \
            or not re.fullmatch(r"(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)(:\d{1,5})?", parts.netloc):
        raise HTTPException(400, "Server address must look like http://host:port")
    return text


@router.put("/config")
async def put_config(body: CsrConfig, user: AdminUser, db: aiosqlite.Connection = Depends(get_db)):
    subnets: list[str] = []
    for entry in body.allowed_subnets:
        text = entry.strip()
        if not text:
            continue
        try:
            network = str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            raise HTTPException(400, f"Not a subnet in CIDR form: {text[:64]}")
        if network not in subnets:
            subnets.append(network)

    values = {
        "csr_allowed_subnets": subnets,
        "csr_ca_id": body.ca_id,
        "csr_template_id": body.template_id,
        "csr_max_per_hour": body.max_per_hour,
        "csr_max_pending": body.max_pending,
        "csr_server_url": _clean_server_url(body.server_url),
    }
    for key, value in values.items():
        await db.execute(
            "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, datetime('now')) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (key, json.dumps(value)),
        )
    await db.commit()
    log.info(f"CSR settings changed by {user['username']}")
    return await load_config(db)


class ApproveRequest(BaseModel):
    ca_id: int
    template_id: int
    note: str = Field(default="", max_length=500)


class RejectRequest(BaseModel):
    note: str = Field(default="", max_length=500)


async def _claim(db: aiosqlite.Connection, request_id: int, status: str, username: str, note: str):
    """Move a pending request to `status`, or refuse. Uncommitted: the first of
    two simultaneous decisions wins and the second finds nothing pending."""
    cur = await db.execute(
        """UPDATE csr_requests SET status = ?, decided_by = ?, decided_at = datetime('now'),
           decision_note = ? WHERE id = ? AND status = 'pending'""",
        (status, username, note or None, request_id),
    )
    if cur.rowcount != 1:
        await db.rollback()
        raise HTTPException(409, "That request is not waiting for a decision")


@router.post("/requests/{request_id}/approve")
async def approve(
    request_id: int, body: ApproveRequest, user: AdminUser, db: aiosqlite.Connection = Depends(get_db),
):
    await _claim(db, request_id, "approved", user["username"], body.note)
    try:
        async with db.execute("SELECT * FROM csr_requests WHERE id = ?", (request_id,)) as cur:
            row = await cur.fetchone()
        cert = await certificates_api.sign_and_store_csr(
            db, row["csr_pem"], body.ca_id, body.template_id,
            f"CSR request {request_id} from {row['source_ip']} approved by {user['username']}",
        )
        await db.execute("UPDATE csr_requests SET certificate_id = ? WHERE id = ?", (cert["id"], request_id))
        # Stored so "download chain" hands out what a web server needs.
        await db.execute(
            "UPDATE certificates SET chain_pem = ? WHERE id = ?",
            (await _full_chain(db, cert["cert_pem"], body.ca_id), cert["id"]),
        )
    except Exception:
        await db.rollback()
        raise
    await db.commit()
    return await _fetch(db, request_id)


@router.post("/requests/{request_id}/reject")
async def reject(
    request_id: int, body: RejectRequest, user: AdminUser, db: aiosqlite.Connection = Depends(get_db),
):
    await _claim(db, request_id, "rejected", user["username"], body.note)
    await db.commit()
    log.info(f"CSR request {request_id} rejected by {user['username']}")
    return await _fetch(db, request_id)


@router.delete("/requests/{request_id}", status_code=204)
async def delete_rejected(request_id: int, user: AdminUser, db: aiosqlite.Connection = Depends(get_db)):
    """Removes a rejected request, so a rejection made by mistake can be undone:
    the row no longer counts against the sender's hourly limit and it can send
    the CSR again. Only rejected ones; the rest are the record of what was
    signed or is still waiting."""
    async with db.execute("SELECT common_name, source_ip FROM csr_requests WHERE id = ?", (request_id,)) as cur:
        row = await cur.fetchone()
    cur = await db.execute("DELETE FROM csr_requests WHERE id = ? AND status = 'rejected'", (request_id,))
    if cur.rowcount != 1:
        await db.rollback()
        raise HTTPException(409, "Only a rejected request can be deleted")
    await db.commit()
    log.info(
        f"Rejected CSR request {request_id} for '{row['common_name']}' from {row['source_ip']} "
        f"deleted by {user['username']}"
    )

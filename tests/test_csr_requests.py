#!/usr/bin/env python3
"""
CSR request tests: a web server sends a CSR, an admin approves it.

Standalone script — run from the repo root:
    python3 tests/test_csr_requests.py

The endpoint a server talks to has no login, so the properties that matter are
the ones that contain it: nothing is accepted until a subnet is listed, nothing
from outside it, one address cannot flood the queue, and nothing is signed until
an admin says so.
"""
from __future__ import annotations

import asyncio
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

REPO_ROOT = Path(__file__).resolve().parents[1]

TMP = Path(tempfile.mkdtemp(prefix="pktcert-csr-"))
(TMP / "config.yaml").write_text(
    f"install_dir: {TMP}\n"
    f"secret_key: {'a' * 64}\n"
    f"credential_key: {Fernet.generate_key().decode()}\n"
    f"suite_token: ''\n"
)
os.environ["PKTCERT_CONFIG"] = str(TMP / "config.yaml")
os.environ["PKTCERT_INSTALL_DIR"] = str(TMP)
sys.path.insert(0, str(REPO_ROOT))

from fastapi.testclient import TestClient         # noqa: E402

from app.database import init_db                  # noqa: E402
from app.dependencies import get_current_user     # noqa: E402
from app.main import app                          # noqa: E402

DB = TMP / "pktcert.db"
FAILURES: list[str] = []
ADMIN = {"id": 1, "username": "alice", "email": "a@t", "role": "admin", "is_active": True}
PEM_TYPE = {"content-type": "application/pkcs10"}


def check(label: str, passed: bool, detail: str = "") -> None:
    print(f"{'PASS' if passed else 'FAIL'}  {label}" + (f"  — {detail}" if detail and not passed else ""))
    if not passed:
        FAILURES.append(label)


def run_sql(sql: str, *params) -> list:
    conn = sqlite3.connect(str(DB))
    try:
        rows = conn.execute(sql, params).fetchall()
        conn.commit()
        return rows
    finally:
        conn.close()


def make_csr(cn: str, sans: list, key=None) -> str:
    key = key or ec.generate_private_key(ec.SECP256R1())
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    # Asking to be a CA, which the signer must ignore.
    builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()


async def main() -> int:
    await init_db()
    app.dependency_overrides[get_current_user] = lambda: ADMIN
    admin = TestClient(app)
    server = TestClient(app, client=("192.0.2.10", 40000))
    other = TestClient(app, client=("192.0.2.11", 40000))
    outsider = TestClient(app, client=("198.51.100.7", 40000))

    ca_id = admin.post("/api/cas/generate", json={
        "name": "CSR Root", "ca_type": "root",
        "key_algorithm": "ec", "key_size": 2048, "validity_days": 3650,
    }).json()["id"]
    tpl_id = admin.post("/api/templates", json={
        "name": "Web", "key_algorithm": "ec", "key_size": 2048, "validity_days": 90,
        "key_usage": ["digital_signature"], "extended_key_usage": ["server_auth"],
    }).json()["id"]
    csr = make_csr("web.example.com", [x509.DNSName("web.example.com")])

    print("\n── nothing is accepted until a subnet is listed ──")
    r = server.post("/csr-submit", content=csr, headers=PEM_TYPE)
    check("refused with no subnet configured", r.status_code == 403, f"HTTP {r.status_code}")

    r = admin.put("/api/csr/config", json={"allowed_subnets": ["not-a-subnet"]})
    check("a malformed subnet is rejected", r.status_code == 400, f"HTTP {r.status_code}")
    r = admin.put("/api/csr/config", json={
        "allowed_subnets": ["192.0.2.0/24"], "ca_id": ca_id, "template_id": tpl_id,
    })
    check("settings save", r.status_code == 200, r.text[:200])
    check("limits default to one an hour and one waiting",
          (r.json()["max_per_hour"], r.json()["max_pending"]) == (1, 1), r.text)

    print("\n── the address shown to servers ──")
    url = r.json()["submit_url"]
    check("an address is offered without setup", url.startswith("http://") and url.endswith(":8763/csr-submit"), url)
    base = {"allowed_subnets": ["192.0.2.0/24"], "ca_id": ca_id, "template_id": tpl_id}
    r = admin.put("/api/csr/config", json={**base, "server_url": "http://pki.example.com:8763/"})
    check("an override is used", r.json().get("submit_url") == "http://pki.example.com:8763/csr-submit", r.text[:200])
    r = admin.put("/api/csr/config", json={**base, "server_url": "http://x.example.com;id"})
    check("an address that is not scheme://host:port is rejected", r.status_code == 400, f"HTTP {r.status_code}")
    admin.put("/api/csr/config", json=base)

    print("\n── who may send, and what ──")
    r = outsider.post("/csr-submit", content=csr, headers=PEM_TYPE)
    check("an address outside the subnet is refused", r.status_code == 403, f"HTTP {r.status_code}")
    r = server.post("/csr-submit", content=csr, headers={"content-type": "text/plain"})
    check("a browser-sendable content type is refused", r.status_code == 415, f"HTTP {r.status_code}")
    r = server.post("/csr-submit", content="hello", headers=PEM_TYPE)
    check("junk is refused", r.status_code == 400, f"HTTP {r.status_code}")
    r = server.post("/csr-submit", content="x" * 20000, headers=PEM_TYPE)
    check("an oversized body is refused", r.status_code == 413, f"HTTP {r.status_code}")
    weak = make_csr("web.example.com", [], rsa.generate_private_key(public_exponent=65537, key_size=1024))
    r = server.post("/csr-submit", content=weak, headers=PEM_TYPE)
    check("a weak key is refused", r.status_code == 400, r.text[:200])
    email = make_csr("web.example.com", [x509.RFC822Name("user@example.com")])
    r = server.post("/csr-submit", content=email, headers=PEM_TYPE)
    check("a non-server name type is refused", r.status_code == 400, r.text[:200])
    check("none of those were recorded", not run_sql("SELECT id FROM csr_requests"))

    print("\n── submit, wait, approve, collect ──")
    r = server.post("/csr-submit", content=csr, headers=PEM_TYPE)
    check("a valid CSR is queued", r.status_code == 202, r.text[:200])
    ticket, request_id = r.json()["ticket"], r.json()["id"]
    check("the ticket is not stored in the clear",
          ticket not in str(run_sql("SELECT * FROM csr_requests")))
    r = server.get(f"/csr-submit/{ticket}")
    check("collecting while waiting says pending", r.status_code == 202, f"HTTP {r.status_code}")
    check("nothing is signed before approval", not run_sql("SELECT id FROM certificates"))
    check("a wrong ticket finds nothing", server.get("/csr-submit/nope").status_code == 404)

    r = admin.post(f"/api/csr/requests/{request_id}/approve", json={"ca_id": 999, "template_id": tpl_id})
    check("approving with a missing CA fails", r.status_code == 404, f"HTTP {r.status_code}")
    check("and leaves the request waiting",
          run_sql("SELECT status FROM csr_requests WHERE id = ?", request_id)[0][0] == "pending")

    r = admin.post(f"/api/csr/requests/{request_id}/approve", json={"ca_id": ca_id, "template_id": tpl_id})
    check("an admin can approve", r.status_code == 200, r.text[:200])
    r = admin.post(f"/api/csr/requests/{request_id}/approve", json={"ca_id": ca_id, "template_id": tpl_id})
    check("but only once", r.status_code == 409, f"HTTP {r.status_code}")
    check("exactly one certificate exists", len(run_sql("SELECT id FROM certificates")) == 1)

    r = server.get(f"/csr-submit/{ticket}")
    check("the server collects its certificate", r.status_code == 200, r.text[:200])
    chain = x509.load_pem_x509_certificates(r.content) if r.status_code == 200 else []
    check("with the issuing CA after it", len(chain) == 2, f"{len(chain)} certificates")
    if chain:
        constraints = chain[0].extensions.get_extension_for_class(x509.BasicConstraints).value
        check("the CSR's request to be a CA is ignored", constraints.ca is False)
    check("outsiders cannot collect", outsider.get(f"/csr-submit/{ticket}").status_code == 403)
    certs = admin.get("/api/certificates").json()
    check("it shows on the Certificates page", [c["common_name"] for c in certs] == ["web.example.com"], str(certs)[:200])

    print("\n── flooding ──")
    r = server.post("/csr-submit", content=csr, headers=PEM_TYPE)
    check("a second request within the hour is refused", r.status_code == 429, f"HTTP {r.status_code}")
    r = other.post("/csr-submit", content=csr, headers=PEM_TYPE)
    check("another host is unaffected", r.status_code == 202, f"HTTP {r.status_code}")
    other_ticket, other_id = r.json()["ticket"], r.json()["id"]
    run_sql("UPDATE csr_requests SET requested_at = datetime('now', '-2 hours') WHERE id = ?", other_id)
    r = other.post("/csr-submit", content=csr, headers=PEM_TYPE)
    check("one still waiting blocks another after the hour", r.status_code == 429, f"HTTP {r.status_code}")

    print("\n── rejection and revocation ──")
    r = admin.post(f"/api/csr/requests/{other_id}/reject", json={"note": "not ours"})
    check("an admin can reject", r.status_code == 200 and r.json()["status"] == "rejected", r.text[:200])
    r = other.get(f"/csr-submit/{other_ticket}")
    check("the server is told it was rejected", r.status_code == 403 and r.json()["status"] == "rejected", r.text[:200])

    r = admin.delete(f"/api/csr/requests/{request_id}")
    check("an approved request cannot be deleted", r.status_code == 409, f"HTTP {r.status_code}")
    r = admin.delete(f"/api/csr/requests/{other_id}")
    check("an admin can delete a rejected request", r.status_code == 204, f"HTTP {r.status_code}")
    check("it is gone from the list", other_id not in [x["id"] for x in admin.get("/api/csr/requests").json()])
    r = other.get(f"/csr-submit/{other_ticket}")
    check("its ticket no longer answers", r.status_code == 404, f"HTTP {r.status_code}")

    cert_id = run_sql("SELECT id FROM certificates")[0][0]
    admin.post(f"/api/certificates/{cert_id}/revoke", json={"reason_code": "superseded"})
    r = server.get(f"/csr-submit/{ticket}")
    check("a revoked certificate is no longer handed out", r.status_code == 410, f"HTTP {r.status_code}")
    listed = {x["id"]: x for x in admin.get("/api/csr/requests").json()}
    check("the CSR list shows it revoked", listed[request_id]["certificate_status"] == "revoked", str(listed[request_id]))

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILED: {', '.join(FAILURES)}")
        return 1
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))

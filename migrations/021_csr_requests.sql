-- CSRs sent in by web servers, waiting for (or given) an admin's decision.
-- See app/api/csr.py. The private key never comes here: a row holds the CSR,
-- who it arrived from, and what was done with it. The pickup ticket the server
-- is handed is stored only as a SHA-256 hash.
CREATE TABLE IF NOT EXISTS csr_requests (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    status          TEXT NOT NULL DEFAULT 'pending',   -- pending | approved | rejected
    common_name     TEXT NOT NULL DEFAULT '',
    subject         TEXT NOT NULL DEFAULT '',
    sans_json       TEXT NOT NULL DEFAULT '[]',
    key_algorithm   TEXT NOT NULL DEFAULT '',
    key_size        INTEGER NOT NULL DEFAULT 0,
    csr_pem         TEXT NOT NULL,
    source_ip       TEXT NOT NULL,
    ticket_hash     TEXT NOT NULL UNIQUE,
    requested_at    TEXT NOT NULL DEFAULT (datetime('now')),
    decided_by      TEXT,
    decided_at      TEXT,
    decision_note   TEXT,
    certificate_id  INTEGER REFERENCES certificates(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_csr_requests_status ON csr_requests(status, requested_at);
CREATE INDEX IF NOT EXISTS idx_csr_requests_source ON csr_requests(source_ip, requested_at);

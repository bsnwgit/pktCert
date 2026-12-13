import { useCallback, useEffect, useState } from 'react'
import { api, CertificateAuthority, CertTemplate, CsrConfig, CsrRequest } from '../api/client'
import { useAuth } from '../store/auth'
import HelpButton from '../components/HelpButton'
import ConfirmPasswordModal from '../components/ConfirmPasswordModal'
import { downloadFile, safeFilename } from '../utils/download'

const STATUS_STYLES: Record<string, string> = {
  pending: 'bg-amber-500/20 text-amber-400 border border-amber-500/40',
  approved: 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40',
  rejected: 'bg-red-500/20 text-red-400 border border-red-500/40',
  revoked: 'bg-gray-500/20 text-gray-400 border border-gray-500/40',
}

const INPUT = 'bg-gray-800 border border-gray-700 rounded-lg px-3 py-1.5 text-sm text-white focus:outline-hidden focus:ring-1 focus:ring-sky-500'

function fmtDate(ts: string | null): string {
  if (!ts) return '—'
  const utc = ts.includes('T') || ts.endsWith('Z') ? ts : ts.replace(' ', 'T') + 'Z'
  return new Date(utc).toLocaleString([], { month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit' })
}

// The clipboard API exists only on https (or localhost), and a proxy frame may
// refuse it, so fall back to copying a selection.
function copySelection(text: string): boolean {
  const area = document.createElement('textarea')
  area.value = text
  area.style.position = 'fixed'
  area.style.opacity = '0'
  document.body.appendChild(area)
  area.select()
  const copied = document.execCommand('copy')
  area.remove()
  return copied
}

async function copyToClipboard(text: string): Promise<boolean> {
  if (!navigator.clipboard) return copySelection(text)
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return copySelection(text)
  }
}

function CopyButton({ text }: { text: string }) {
  const [result, setResult] = useState<'copied' | 'failed' | null>(null)
  useEffect(() => {
    if (!result) return
    const timer = setTimeout(() => setResult(null), 2000)
    return () => clearTimeout(timer)
  }, [result])
  return (
    <button onClick={async () => setResult(await copyToClipboard(text) ? 'copied' : 'failed')} aria-live="polite"
      className={`text-xs ${result === 'copied' ? 'text-emerald-400' : result === 'failed' ? 'text-red-400' : 'text-sky-400 hover:text-sky-300'}`}>
      {result === 'copied' ? '✓ Copied' : result === 'failed' ? 'Copy failed' : 'Copy'}
    </button>
  )
}

function Command({ label, text }: { label: string; text: string }) {
  return (
    <div>
      <div className="flex items-center justify-between">
        <p className="text-xs text-white">{label}</p>
        <CopyButton text={text} />
      </div>
      <pre className="bg-gray-950 border border-gray-800 rounded-lg p-2 text-xs text-white font-mono whitespace-pre-wrap break-all">{text}</pre>
    </div>
  )
}

type Choice = { ca_id?: number; template_id?: number; note?: string }

export default function Csr() {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const [requests, setRequests] = useState<CsrRequest[]>([])
  const [config, setConfig] = useState<CsrConfig | null>(null)
  const [subnetText, setSubnetText] = useState('')
  const [cas, setCas] = useState<CertificateAuthority[]>([])
  const [templates, setTemplates] = useState<CertTemplate[]>([])
  const [choice, setChoice] = useState<Record<number, Choice>>({})
  const [busy, setBusy] = useState<number | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)
  const [download, setDownload] = useState<CsrRequest | null>(null)

  // Only the queue is refreshed on a timer, so settings being edited are not overwritten.
  const loadRequests = useCallback(async () => {
    try { setRequests(await api.getCsrRequests()) }
    catch (e: any) { setError(e.message ?? 'Could not load CSR requests') }
  }, [])

  useEffect(() => {
    loadRequests()
    const timer = setInterval(loadRequests, 15000)
    return () => clearInterval(timer)
  }, [loadRequests])

  useEffect(() => {
    Promise.all([api.getCsrConfig(), api.getCas(), api.getTemplates()])
      .then(([cfg, caList, templateList]) => {
        setConfig(cfg)
        setSubnetText(cfg.allowed_subnets.join('\n'))
        setCas(caList.filter(c => c.status === 'active'))
        setTemplates(templateList)
      })
      .catch((e: any) => setError(e.message ?? 'Could not load CSR settings'))
  }, [])

  const run = async (id: number, action: () => Promise<unknown>) => {
    setBusy(id)
    setError(null)
    setMessage(null)
    try {
      await action()
      await loadRequests()
    } catch (e: any) {
      setError(e.message ?? 'That did not work')
    } finally {
      setBusy(null)
    }
  }

  const save = async () => {
    if (!config) return
    setError(null)
    setMessage(null)
    try {
      const saved = await api.saveCsrConfig({ ...config, allowed_subnets: subnetText.split(/[\s,]+/).filter(Boolean) })
      setConfig(saved)
      setSubnetText(saved.allowed_subnets.join('\n'))
      setMessage('CSR settings saved.')
    } catch (e: any) {
      setError(e.message ?? 'Could not save the CSR settings')
    }
  }

  const revoke = (r: CsrRequest) => {
    if (!r.certificate_id || !window.confirm(`Revoke the certificate for ${r.common_name}? This cannot be undone.`)) return
    run(r.id, async () => {
      const res = await api.revokeCertificate(r.certificate_id!, 'Revoked from the CSR page')
      if (res.pending_approval) setMessage(res.detail ?? 'Revocation is awaiting approval.')
    })
  }

  const remove = (r: CsrRequest) => {
    if (!window.confirm(`Delete the rejected request for ${r.common_name}? The server can then send it again.`)) return
    run(r.id, () => api.deleteCsr(r.id))
  }

  // A saved default only counts while it still names something that can be used.
  const caFor = (r: CsrRequest) => choice[r.id]?.ca_id ?? cas.find(c => c.id === config?.ca_id)?.id
  const templateFor = (r: CsrRequest) => choice[r.id]?.template_id ?? templates.find(t => t.id === config?.template_id)?.id

  const pending = requests.filter(r => r.status === 'pending')
  const decided = requests.filter(r => r.status !== 'pending')
  const submitUrl = config?.submit_url ?? ''

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2">
        <h1 className="text-xl font-bold text-white">CSR Requests</h1>
        <HelpButton title="CSR Requests — How It Works">
          <p>A web server creates its own key and sends only a certificate signing request (CSR). Nothing is signed until an admin approves it here, and the private key never leaves the server.</p>
          <p>The server endpoint has no login, so it only answers addresses inside the allowed subnets below, and limits each address. With no subnet listed, nothing is accepted.</p>
          <p>To renew, the server sends a new CSR.</p>
        </HelpButton>
      </div>

      {error && <div className="bg-red-900/20 border border-red-800/40 rounded-xl p-3 text-sm text-red-400">{error}</div>}
      {message && <div className="bg-gray-900 border border-gray-800 rounded-xl p-3 text-sm text-white">{message}</div>}

      {submitUrl && (
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-4">
          <div className="flex items-center justify-between gap-3">
            <p className="text-xs text-white">Web servers send their CSR to</p>
            <CopyButton text={submitUrl} />
          </div>
          <p className="text-base text-sky-300 font-mono break-all">{submitUrl}</p>
          <p className="text-xs text-white mt-2">
            The <span className="font-mono">/csr-submit</span> path may not be needed: some apps add it themselves.
            For those, enter only <span className="text-sky-300 font-mono break-all">{submitUrl.replace(/\/csr-submit$/, '')}</span>
          </p>
        </div>
      )}

      {config && config.allowed_subnets.length === 0 && (
        <div className="bg-amber-900/20 border border-amber-800/40 rounded-xl p-4 text-sm text-amber-300">
          No subnet is allowed yet, so servers cannot send requests. Add one under Settings below.
        </div>
      )}

      {/* ── Waiting ─────────────────────────────────────────────────────── */}
      <h2 className="text-sm font-semibold text-white">Waiting for approval ({pending.length})</h2>
      {pending.length === 0 && (
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-6 text-center text-sm text-white">No requests waiting.</div>
      )}
      {pending.map(r => (
        <div key={r.id} className="bg-gray-900 border border-gray-800 rounded-xl p-4 space-y-2">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-white font-medium break-all">{r.common_name}</span>
            <span className={`text-xs px-2 py-0.5 rounded-full ${STATUS_STYLES.pending}`}>pending</span>
          </div>
          <p className="text-xs text-white">From <span className="text-sky-300">{r.source_ip}</span> · {fmtDate(r.requested_at)} · {r.key_algorithm.toUpperCase()} {r.key_size}</p>
          <p className="text-xs text-white font-mono break-all">Subject: {r.subject || '—'}</p>
          <p className="text-xs text-white font-mono break-all">Names: {r.sans.join(', ') || '—'}</p>
          {isAdmin && (
            <div className="flex gap-2 flex-wrap items-center">
              <select aria-label="Certificate authority" className={INPUT} value={caFor(r) ?? ''}
                onChange={e => setChoice({ ...choice, [r.id]: { ...choice[r.id], ca_id: Number(e.target.value) || undefined } })}>
                <option value="">Certificate authority…</option>
                {cas.map(c => <option key={c.id} value={c.id}>{c.name}</option>)}
              </select>
              <select aria-label="Template" className={INPUT} value={templateFor(r) ?? ''}
                onChange={e => setChoice({ ...choice, [r.id]: { ...choice[r.id], template_id: Number(e.target.value) || undefined } })}>
                <option value="">Template…</option>
                {templates.map(t => <option key={t.id} value={t.id}>{t.name} — {t.validity_days} days</option>)}
              </select>
              <input className={INPUT} placeholder="Note (optional)" value={choice[r.id]?.note ?? ''}
                onChange={e => setChoice({ ...choice, [r.id]: { ...choice[r.id], note: e.target.value } })} />
              <button disabled={busy === r.id || !caFor(r) || !templateFor(r)}
                onClick={() => run(r.id, () => api.approveCsr(r.id, { ca_id: caFor(r)!, template_id: templateFor(r)!, note: choice[r.id]?.note }))}
                className="text-xs bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-lg px-3 py-1.5">
                Approve
              </button>
              <button disabled={busy === r.id} onClick={() => run(r.id, () => api.rejectCsr(r.id, choice[r.id]?.note ?? ''))}
                className="text-xs bg-red-600 hover:bg-red-500 disabled:opacity-50 text-white rounded-lg px-3 py-1.5">
                Reject
              </button>
            </div>
          )}
        </div>
      ))}

      {/* ── Decided ─────────────────────────────────────────────────────── */}
      <h2 className="text-sm font-semibold text-white">History and certificates</h2>
      {decided.length === 0 && (
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-6 text-center text-sm text-white">Nothing decided yet.</div>
      )}
      {decided.map(r => {
        const state = r.certificate_status === 'revoked' ? 'revoked' : r.status
        return (
          <div key={r.id} className="bg-gray-900 border border-gray-800 rounded-xl p-4 flex items-start justify-between gap-3 flex-wrap">
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-white font-medium break-all">{r.common_name}</span>
                <span className={`text-xs px-2 py-0.5 rounded-full ${STATUS_STYLES[state]}`}>{state}</span>
              </div>
              <p className="text-xs text-white mt-1">
                From <span className="text-sky-300">{r.source_ip}</span> · {r.status} by {r.decided_by} · {fmtDate(r.decided_at)}
                {r.certificate_not_after ? ` · expires ${fmtDate(r.certificate_not_after)}` : ''}
                {r.decision_note ? ` · ${r.decision_note}` : ''}
              </p>
            </div>
            {isAdmin && r.certificate_id && state === 'approved' && (
              <div className="flex gap-2">
                <button onClick={() => setDownload(r)}
                  className="text-xs bg-gray-800 hover:bg-gray-700 text-sky-300 border border-gray-700 rounded-lg px-3 py-1.5">
                  Download chain
                </button>
                <button onClick={() => revoke(r)} disabled={busy === r.id}
                  className="text-xs bg-red-600 hover:bg-red-500 disabled:opacity-50 text-white rounded-lg px-3 py-1.5">
                  Revoke
                </button>
              </div>
            )}
            {isAdmin && r.status === 'rejected' && (
              <button onClick={() => remove(r)} disabled={busy === r.id}
                className="text-xs bg-red-600 hover:bg-red-500 disabled:opacity-50 text-white rounded-lg px-3 py-1.5">
                Delete
              </button>
            )}
          </div>
        )
      })}

      {/* ── Settings ────────────────────────────────────────────────────── */}
      <h2 className="text-sm font-semibold text-white">Settings</h2>
      {config && (
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-4 space-y-3">
          <label className="block text-xs text-white">
            Allowed subnets (CIDR, one per line)
            <textarea rows={4} value={subnetText} disabled={!isAdmin} placeholder="192.0.2.0/24"
              onChange={e => setSubnetText(e.target.value)} className={`${INPUT} block w-full mt-1 font-mono`} />
          </label>
          <label className="block text-xs text-white">
            Server address (leave empty to use this machine's address)
            <input value={config.server_url} disabled={!isAdmin} placeholder="http://pktcert.example.com:8763"
              onChange={e => setConfig({ ...config, server_url: e.target.value })} className={`${INPUT} block w-full mt-1 font-mono`} />
          </label>
          <div className="flex gap-4 flex-wrap">
            <label className="text-xs text-white">
              Requests per hour, per host
              <input type="number" min={1} max={1000} value={config.max_per_hour} disabled={!isAdmin}
                onChange={e => setConfig({ ...config, max_per_hour: Number(e.target.value) })} className={`${INPUT} block w-32 mt-1`} />
            </label>
            <label className="text-xs text-white">
              Waiting at once, per host
              <input type="number" min={1} max={1000} value={config.max_pending} disabled={!isAdmin}
                onChange={e => setConfig({ ...config, max_pending: Number(e.target.value) })} className={`${INPUT} block w-32 mt-1`} />
            </label>
            <label className="text-xs text-white">
              Default certificate authority
              <select value={config.ca_id ?? ''} disabled={!isAdmin} className={`${INPUT} block mt-1`}
                onChange={e => setConfig({ ...config, ca_id: Number(e.target.value) || null })}>
                <option value="">None</option>
                {cas.map(c => <option key={c.id} value={c.id}>{c.name}</option>)}
              </select>
            </label>
            <label className="text-xs text-white">
              Default template (sets validity)
              <select value={config.template_id ?? ''} disabled={!isAdmin} className={`${INPUT} block mt-1`}
                onChange={e => setConfig({ ...config, template_id: Number(e.target.value) || null })}>
                <option value="">None</option>
                {templates.map(t => <option key={t.id} value={t.id}>{t.name} — {t.validity_days} days</option>)}
              </select>
            </label>
          </div>
          {isAdmin && (
            <button onClick={save} className="text-sm bg-sky-600 hover:bg-sky-500 text-white rounded-lg px-4 py-2">Save</button>
          )}
        </div>
      )}

      {/* ── Server commands ─────────────────────────────────────────────── */}
      <h2 className="text-sm font-semibold text-white">Commands for the web server</h2>
      <div className="bg-gray-900 border border-gray-800 rounded-xl p-4 space-y-3">
        <Command label="1. Create a key and CSR (change the name)"
          text={'openssl req -new -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=www.example.com" -addext "subjectAltName=DNS:www.example.com"'} />
        <Command label="2. Send it; keep the collect_url from the reply"
          text={`curl --fail-with-body -sS -H "Content-Type: application/pkcs10" --data-binary @server.csr ${submitUrl}`} />
        <Command label="3. After approval, collect the certificate chain"
          text={'curl --fail-with-body -sS -o server.crt -w "%{http_code}\\n" COLLECT_URL'} />
        <p className="text-xs text-white">Step 3 prints 200 when server.crt holds the certificate, and 202 while it is still waiting.</p>
      </div>

      {download && (
        <ConfirmPasswordModal
          title="Confirm your password"
          description="Re-enter your current password to download the certificate chain. This access is logged."
          onClose={() => setDownload(null)}
          onConfirm={async password => {
            const res = await api.downloadCertificate(download.certificate_id!, 'chain', password)
            downloadFile(`${safeFilename(download.common_name)}-chain.pem`, res.pem)
          }}
        />
      )}
    </div>
  )
}

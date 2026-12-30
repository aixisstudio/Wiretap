import { memo, useEffect, useState } from 'react'
import { ArrowUpRight, Clock3, ShieldCheck, ShieldX, ChevronsDown, Minus } from 'lucide-react'
import { apiBase, authHeaders } from '../api'
import { useT } from '../i18n'
import './ask.css'

export function decision(row, life, wide, allow) {
  const once = row.once_only || !row.process || life === 'once'
  return { request_id: row.request_id, remote_ip: row.remote_ip, remote_port: row.remote_port,
    proto: row.proto, process: row.process, once, allow, lifetime: once ? 'session' : life,
    all_destinations: !once && wide }
}

export function groupRows(rows) {
  const groups = new Map()
  for (const row of rows) {
    const key = row.process || ''
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key).push(row)
  }
  return groups
}

async function call(body) {
  if (window.wiretapAsk) return body ? window.wiretapAsk.decide(body) : window.wiretapAsk.read()
  const path = body ? 'verdict' : 'pending'
  const response = await fetch((await apiBase()) + '/security/ask/' + path, {
    headers: await authHeaders(body ? {'Content-Type':'application/json'} : {}),
    method: body ? 'POST' : 'GET', body: body && JSON.stringify(body),
    cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(3500),
  })
  if (!response.ok) throw new Error('HTTP ' + response.status)
  return response.json()
}

const endpoint = r => (r.remote_ip.includes(':') ? '[' + r.remote_ip + ']' : r.remote_ip) + ':' + r.remote_port

export function Choice({row, onResult}) {
  const { t } = useT()
  const [life, setLife] = useState('once')
  const [minutes, setMinutes] = useState(30)
  const [wide, setWide] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function answer(allow) {
    if (life === 'custom' && !(Number.isInteger(minutes) && minutes >= 1 && minutes <= 1440)) {
      setError('1–1440 min')
      return
    }
    const body = decision(row, life === 'custom' ? 'ttl_' + minutes : life, wide, allow)
    if (busy) return
    if ((wide || life === 'permanent') && !window.confirm([
      t(allow ? 'alert_act_allow' : 'alert_act_deny') + ' · ' + (life === 'custom' ? minutes + ' min' : t('ask_' + life)),
      row.process, wide ? t('ask_wide') : endpoint(row), t('ask_matches'),
    ].join('\n'))) return
    setBusy(true)
    try {
      const result = await call(body)
      if (!result.ok) throw new Error(t('fw_not_applied'))
      onResult()
    } catch (e) { setError(e.message); setBusy(false) }
  }
  return <>
    <div className="ask-target"><ArrowUpRight size={17}/><bdi>{endpoint(row)}</bdi>
      <span>{row.proto}</span><small>:{row.src_port}</small></div>
    <div className="ask-time"><Clock3 size={15}/>
      <select aria-label={t('ask_time')} value={life} disabled={row.once_only || !row.process || busy}
        onChange={e => {setLife(e.target.value); setWide(false)}}>
        {['once','10m','custom','exit','session','boot','permanent'].map(k =>
          <option value={k} key={k}>{t('ask_' + k)}</option>)}
      </select>
      {life === 'custom' && <input type="number" aria-label="min" min="1" max="1440"
        style={{width:64}} value={minutes || ''} disabled={busy}
        onChange={e => setMinutes(Number(e.target.value))} />}
      <label><input disabled={life === 'once' || busy} type="checkbox" checked={wide}
        onChange={e => setWide(e.target.checked)} /> {t('ask_wide')}</label>
    </div>
    {life !== 'once' && <p>{t('ask_matches')}</p>}
    {error && <p role="alert">{error}</p>}
    <div className="ask-actions">
      <button disabled={busy} onClick={() => answer(false)}><ShieldX size={16}/>{t('alert_act_deny')}</button>
      <button disabled={busy} onClick={() => answer(true)}><ShieldCheck size={16}/>{t('alert_act_allow')}</button>
    </div>
  </>
}

export default memo(function AskInbox({ standalone = false }) {
  const { t } = useT()
  const [rows, setRows] = useState([])
  const [id, setId] = useState(null)
  const [collapsed, setCollapsed] = useState(false)
  const [error, setError] = useState('')
  const [revision, refresh] = useState(0)
  useEffect(() => {
    let closed = false, timer, reading = false, failures = 0, last = -Infinity, blocked = false
    let active = false
    const warn = event => {
      if (!active || standalone || window.wiretap) return
      event.preventDefault()
      event.returnValue = true
    }
    window.addEventListener('beforeunload', warn)
    async function read() {
      if (closed || reading) return
      clearTimeout(timer)
      reading = true
      last = performance.now()
      let wait = 5000
      try {
        const data = await call()
        if (closed) return
        active = data.running
        const live = data.pending
        if (!Array.isArray(live)) throw new Error(t('fw_not_applied'))
        failures = 0
        setError(data.error || '')
        setRows(old => !old.length && !live.length ? old : live)
        if (!live.length) { setId(null); setCollapsed(false) }
        else setId(old => old === null ? live[0].request_id : old)
        if (data.running) wait = 500
      } catch (e) {
        if (closed) return
        setRows([])
        setError(e.message)
        if (++failures >= 3 || /HTTP (401|403|404|429)/.test(e.message)) { blocked = true; return }
      } finally { reading = false }
      if (!closed) timer = setTimeout(read, wait)
    }
    read()
    const wake = () => {
      if (!blocked && !reading) {
        clearTimeout(timer)
        timer = setTimeout(read, Math.max(0, 350 - (performance.now() - last)))
      }
    }
    window.addEventListener('wiretap-ask', wake)
    return () => { window.removeEventListener('beforeunload', warn); closed = true; clearTimeout(timer); window.removeEventListener('wiretap-ask', wake) }
  }, [revision, t])
  if (!rows.length && !error && !standalone) return null
  const selected = rows.find(r => r.request_id === id)
  const groups = groupRows(rows)
  const reset = () => { setRows([]); setId(null); refresh(n => n + 1) }
  const short = name => name ? name.split('/').pop() : '?'
  return <section className={'ask-inbox' + (standalone ? ' standalone' : '')} aria-label={t('ask_title')}>
    <header><ShieldCheck size={18}/><strong>{t('ask_title')}</strong><span>{rows.length}</span>
      {selected && <time>{Math.ceil(selected.remaining_ms / 1000)} s</time>}
      {!standalone && <button aria-label={t('ask_compact')} onClick={() => setCollapsed(!collapsed)}>
        {collapsed ? <ChevronsDown size={16}/> : <Minus size={16}/>}</button>}
    </header>
    {!collapsed && <main>
      {error && <button role="alert" onClick={reset}>{t('status_error')} · {error} ↻</button>}
      {rows.length > 0 && <>
        <nav>{Array.from(groups, ([name, list]) =>
          <button key={name} title={name} aria-pressed={!!selected && (selected.process || '') === name}
            onClick={() => setId(list[0].request_id)}><bdi>{short(name)}</bdi> · {list.length}</button>)}</nav>
        <select aria-label={t('ask_flow')} value={selected ? id : ''} onChange={e => setId(e.target.value)}>
          {!selected && <option value="" disabled>{t('ask_flow')}</option>}
          {Array.from(groups, ([name, list]) => <optgroup key={name} label={name || '?'}>
            {list.map(r => <option key={r.request_id} value={r.request_id}>
              {short(name)} → {endpoint(r)} {r.proto} · :{r.src_port}
            </option>)}
          </optgroup>)}
        </select>
        {selected && <><p dir="ltr"><bdi>{selected.process || '?'}</bdi></p>
          <Choice key={id} row={selected} onResult={reset} /></>}
      </>}
    </main>}
  </section>
})

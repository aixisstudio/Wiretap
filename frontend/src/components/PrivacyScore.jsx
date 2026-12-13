/**
 * Wiretap — privacy score widget.
 *
 * EN: Renders the 0–100 score as an SVG donut plus the top contributing
 *     factors. `factors` entries carry an i18n `key` + `args` so the labels
 *     stay translated; `bad` flags penalties vs. positive signals.
 * FR: Affiche le score de 0 à 100 sous forme de donut SVG plus les principaux
 *     facteurs. Les entrées `factors` portent une `key` i18n + `args` pour que
 *     les libellés restent traduits ; `bad` distingue pénalités et signaux
 *     positifs.
 */
import {
  Radio, BarChart2, Target, Activity,
  AlertTriangle, Unlock, ShieldAlert, Bell,
  Lock, CheckCircle2, Filter, Download, ChevronRight,
} from 'lucide-react'
import { useState } from 'react'
import { useT } from '../i18n'

// EN: Download a factor's evidence list as a JSON file — the "exportable"
//     half of issue #137, no backend call needed.
// FR: Télécharge la liste des preuves d'un facteur en JSON : la moitié
//     « exportable » de l'issue #137, sans appel backend.
function exportDetail(key, detail) {
  const blob = new Blob([JSON.stringify(detail, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `wiretap-${key}.json`
  a.click()
  URL.revokeObjectURL(url)
}

// EN: Icon lookup by the string key produced by the scoring engine.
// FR: Table d'icônes indexée par la clé chaîne produite par le moteur de score.
const SCORE_ICONS = {
  'radio':          Radio,
  'bar-chart':      BarChart2,
  'target':         Target,
  'activity':       Activity,
  'alert-triangle': AlertTriangle,
  'unlock':         Unlock,
  'shield-alert':   ShieldAlert,
  'bell':           Bell,
  'lock':           Lock,
  'check-circle':   CheckCircle2,
}

const R      = 34
const CIRC   = 2 * Math.PI * R
const STROKE = 7

export default function PrivacyScore({ score, grade, color, labelKey, factors, onApplyFilter }) {
  const { t } = useT()
  const [openKey, setOpenKey] = useState(null)
  const filled   = (score / 100) * CIRC
  const badCount = factors.filter(f => f.bad).length

  return (
    <div style={{ padding: '14px 16px' }}>
      <div style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: 1, marginBottom: 10 }}>
        {t('privacy_title')}
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
        {/* EN: Donut — arc length proportional to the score.
            FR: Donut — longueur d'arc proportionnelle au score. */}
        <div style={{ flexShrink: 0 }}>
          <svg width={84} height={84}>
            <circle cx={42} cy={42} r={R} fill="none" stroke="var(--surface-2)" strokeWidth={STROKE} />
            <circle
              cx={42} cy={42} r={R}
              fill="none" stroke={color} strokeWidth={STROKE}
              strokeDasharray={`${filled} ${CIRC - filled}`}
              strokeLinecap="round"
              transform="rotate(-90 42 42)"
              style={{ transition: 'stroke-dasharray 0.6s ease' }}
            />
            {/* EN: score only — no letter grade, vertically centred.
                FR: score seul — pas de lettre, centré verticalement. */}
            <text x={42} y={49} textAnchor="middle" fill={color} fontSize={22} fontWeight={700} fontFamily="system-ui">
              {score}
            </text>
          </svg>
        </div>

        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ fontSize: 13, fontWeight: 700, color, marginBottom: 2 }}>{t(labelKey)}</div>
          <div style={{ fontSize: 10, color: 'var(--text-muted)', marginBottom: 8 }}>
            {t('privacy_risk_factors', badCount)}
          </div>

          {/* EN: Top 3 factors — clickable rows: expand the evidence drawer,
                  and rows mapped to a graph category offer a filter shortcut
                  (issue #137).
              FR: Top 3 des facteurs : lignes cliquables qui ouvrent le tiroir
                  de preuves ; les lignes liées à une catégorie du graphe
                  proposent un raccourci de filtre (issue #137). */}
          {factors.slice(0, 3).map((f, i) => {
            const Icon = SCORE_ICONS[f.icon]
            const hasDetail = Array.isArray(f.detail) && f.detail.length > 0
            const isOpen = openKey === f.key
            return (
              <div key={i}>
                <div
                  role={hasDetail ? 'button' : undefined}
                  tabIndex={hasDetail ? 0 : undefined}
                  onClick={() => hasDetail && setOpenKey(isOpen ? null : f.key)}
                  onKeyDown={e => hasDetail && e.key === 'Enter' && setOpenKey(isOpen ? null : f.key)}
                  style={{
                    display: 'flex', alignItems: 'center', gap: 6, marginBottom: 4,
                    cursor: hasDetail ? 'pointer' : 'default',
                  }}
                >
                  {Icon && <Icon size={12} color={f.bad ? 'var(--text-dim)' : '#22c55e'} />}
                  <span style={{
                    fontSize: 10, color: f.bad ? 'var(--text-2)' : 'var(--text-muted)',
                    flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                  }}>
                    {t(f.key, ...f.args)}
                  </span>
                  {f.bad && f.penalty > 0 && (
                    <span style={{ fontSize: 9, color: '#ef4444', flexShrink: 0 }}>-{f.penalty}</span>
                  )}
                  {f.filterCat && onApplyFilter && (
                    <span
                      role="button" tabIndex={0} title={t('privacy_filter_graph')}
                      onClick={e => { e.stopPropagation(); onApplyFilter(f.filterCat) }}
                      onKeyDown={e => { if (e.key === 'Enter') { e.stopPropagation(); onApplyFilter(f.filterCat) } }}
                      style={{ display: 'flex', flexShrink: 0, opacity: 0.7 }}
                    >
                      <Filter size={10} color="var(--accent)" />
                    </span>
                  )}
                  {hasDetail && (
                    <span
                      role="button" tabIndex={0} title={t('export_btn')}
                      onClick={e => { e.stopPropagation(); exportDetail(f.key, f.detail) }}
                      onKeyDown={e => { if (e.key === 'Enter') { e.stopPropagation(); exportDetail(f.key, f.detail) } }}
                      style={{ display: 'flex', flexShrink: 0, opacity: 0.7 }}
                    >
                      <Download size={10} color="var(--accent)" />
                    </span>
                  )}
                  {hasDetail && (
                    <ChevronRight
                      size={10} color="var(--text-faint)"
                      style={{ flexShrink: 0, transform: isOpen ? 'rotate(90deg)' : 'none', transition: 'transform 0.15s' }}
                    />
                  )}
                </div>
                {isOpen && hasDetail && (
                  <div style={{
                    margin: '0 0 6px 18px', maxHeight: 110, overflowY: 'auto',
                    borderLeft: '2px solid var(--border)', paddingLeft: 6,
                  }}>
                    {f.detail.slice(0, 12).map((d, j) => (
                      <div key={j} style={{
                        fontSize: 9, color: 'var(--text-muted)', lineHeight: 1.6,
                        overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                      }}>
                        {d.ip ? `${d.label || d.ip}${d.org ? ` · ${d.org}` : ''}` : `${d.type || ''}${d.process ? ` · ${d.process}` : ''}${d.ip ? ` · ${d.ip}` : ''}`}
                      </div>
                    ))}
                    {f.detail.length > 12 && (
                      <div style={{ fontSize: 9, color: 'var(--text-faint)' }}>
                        {t('privacy_more_hosts', f.detail.length - 12)}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )
          })}

          {factors.length > 3 && (
            <div style={{ fontSize: 9, color: 'var(--text-faint)', marginTop: 2 }}>
              {t('privacy_more_factors', factors.length - 3)}
            </div>
          )}
        </div>
      </div>

      {/* EN: Gradient scale with the score cursor.
          FR: Échelle en dégradé avec le curseur du score. */}
      <div style={{ marginTop: 12 }}>
        <div style={{
          height: 4, borderRadius: 2,
          background: 'linear-gradient(to right, #ef4444, #f97316, #f59e0b, #84cc16, #22c55e)',
          position: 'relative',
        }}>
          <div style={{
            position: 'absolute', left: `${score}%`, top: '50%',
            transform: 'translate(-50%, -50%)',
            width: 10, height: 10, borderRadius: '50%',
            background: color, border: '2px solid var(--bg)',
            boxShadow: `0 0 6px ${color}`,
            transition: 'left 0.6s ease',
          }} />
        </div>
        <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 3 }}>
          <span style={{ fontSize: 8, color: '#ef4444' }}>{t('privacy_critical_label')}</span>
          <span style={{ fontSize: 8, color: '#22c55e' }}>{t('privacy_excellent_label')}</span>
        </div>
      </div>
    </div>
  )
}

/**
 * Wiretap — alert timestamp tests (Vitest).
 *
 * EN: Backend alerts carry ISO 8601 timestamps WITH an offset ("+00:00");
 *     the relative time must never render as "NaNh ago".
 * FR: Les alertes du backend portent des horodatages ISO 8601 AVEC décalage
 *     (« +00:00 ») ; le temps relatif ne doit jamais afficher « NaNh ago ».
 */
import { describe, it, expect } from 'vitest'
import { parseTs, timeAgo } from './AlertPanel'

const t = (key, n) => `${key}:${n ?? ''}`
const NOW = Date.parse('2026-10-05T12:00:00Z')

describe('parseTs', () => {
  it('parses offset, Z and naive timestamps as UTC', () => {
    expect(parseTs('2026-10-05T11:00:00+00:00').getTime()).toBe(NOW - 3600e3)
    expect(parseTs('2026-10-05T11:00:00Z').getTime()).toBe(NOW - 3600e3)
    expect(parseTs('2026-10-05T11:00:00').getTime()).toBe(NOW - 3600e3)
  })
})

describe('timeAgo', () => {
  it('formats backend offset timestamps', () => {
    expect(timeAgo('2026-10-05T11:59:30.123456+00:00', t, NOW)).toBe('time_seconds:29')
    expect(timeAgo('2026-10-05T10:00:00+00:00', t, NOW)).toBe('time_hours:2')
  })
  it('never returns NaN', () => {
    expect(timeAgo('garbage', t, NOW)).toBe('')
  })
})

import { detailText, filterAlerts } from './AlertPanel'

describe('detailText', () => {
  it('joins primitive arrays', () => {
    expect(detailText(['c2', 'exfil'])).toBe('c2, exfil')
    expect(detailText([1, 2, 3])).toBe('1, 2, 3')
  })
  it('serializes objects inside arrays instead of [object Object]', () => {
    const out = detailText([{ id: 1 }, { id: 2 }])
    expect(out).not.toContain('[object Object]')
    expect(out).toContain('"id":1')
  })
  it('serializes plain objects', () => {
    expect(detailText({ host: '1.2.3.4' })).toBe('{"host":"1.2.3.4"}')
  })
  it('passes primitives through', () => {
    expect(detailText('proc:firefox')).toBe('proc:firefox')
    expect(detailText(443)).toBe('443')
  })
})

describe('filterAlerts', () => {
  const rows = [
    { id: 1, severity: 'critical' },
    { id: 2, severity: 'warning' },
    { id: 3, severity: 'info' },
    { id: 4, severity: 'warning' },
  ]
  it('null returns all rows', () => {
    expect(filterAlerts(rows, null)).toHaveLength(4)
  })
  it('filters to one severity', () => {
    expect(filterAlerts(rows, 'warning').map(r => r.id)).toEqual([2, 4])
    expect(filterAlerts(rows, 'critical')).toHaveLength(1)
  })
})

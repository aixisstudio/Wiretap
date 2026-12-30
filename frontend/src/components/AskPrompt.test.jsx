import { expect, test, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { AlertPanel } from './AlertPanel'

vi.mock('../i18n', () => ({ useT: () => ({ t: k => k }) }))

function render(process) {
  const alert = {
    type: 'ASK_VERDICT', severity: 'warning', id: 'test', timestamp: new Date().toISOString(),
    details: { request_id: 'live', remote_ip: '192.0.2.2', remote_port: 443, proto: 'TCP', process },
  }
  return renderToStaticMarkup(<AlertPanel alerts={[alert]} />)
}

test('history displays owner and destination without live actions', () => {
  const html = render('1000:/opt/test')
  expect(html).toContain('1000:/opt/test')
  expect(html).toContain('192.0.2.2')
  expect(html).not.toContain('ask_permanent')
  expect(html).not.toContain('ask_exit')
})

test('historical unknown flows cannot be decided again', () => {
  const html = render(null)
  expect(html).not.toContain('alert_act_allow_once')
  expect(html).not.toContain('alert_act_deny_once')
  expect(html).not.toContain('ask_permanent')
})

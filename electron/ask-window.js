const { pathToFileURL } = require('node:url')
const path = require('node:path')

function trusted(event, win, url) {
  return !!win && !win.isDestroyed() && event.sender === win.webContents
    && event.senderFrame === win.webContents.mainFrame && event.senderFrame?.url === url
}

// One window per queue / Une fenêtre pour toute la file.
function monitor({ index, invoke }, { BrowserWindow, ipcMain } = require('electron')) {
  const url = pathToFileURL(index).href
  let win, timer, stopped = false, dismissed = false, failure
  let dismissedIds = new Set()
  let snapshot = {running:false, pending:[]}
  const ensure = event => {
    if (!trusted(event, win, url)) throw new Error('Untrusted Ask frame')
  }
  ipcMain.handle('ask:read', event => {
    ensure(event)
    if (failure) throw new Error(failure)
    return snapshot
  })
  ipcMain.handle('ask:decide', async (event, input) => {
    ensure(event)
    const row = snapshot.pending.find(r => r.request_id === input?.request_id)
    if (!row || typeof input.allow !== 'boolean' || typeof input.once !== 'boolean'
      || typeof input.all_destinations !== 'boolean'
      || typeof input.lifetime !== 'string'
      || (!['session','exit','10m','boot','permanent'].includes(input.lifetime)
        && !/^ttl_[1-9][0-9]{0,3}$/.test(input.lifetime))
      || (input.once && (input.all_destinations || input.lifetime !== 'session'))
      || ((!row.process || row.once_only) && !input.once)) return {ok:false}
    const { request_id, process, proto, remote_ip, remote_port } = row
    const { allow, once, lifetime, all_destinations } = input
    const result = await invoke('verdict', {request_id, process, proto, remote_ip, remote_port,
      allow, once, lifetime, all_destinations})
    if (result.ok) snapshot.pending = snapshot.pending.filter(r => r.request_id !== request_id)
    return result
  })
  function show() {
    dismissed = false
    if ((!snapshot.pending.length && !snapshot.error) || stopped) return
    if (win) { win.showInactive(); return }
    const w = new BrowserWindow({
      width: 446, height: 440, minWidth: 380, minHeight: 350,
      show:false, alwaysOnTop:true, autoHideMenuBar:true, title:'Wiretap • Ask',
      webPreferences:{preload:path.join(__dirname,'ask-preload.js'),
        sandbox:true, contextIsolation:true, nodeIntegration:false, backgroundThrottling:false},
    })
    win = w
    w.webContents.setWindowOpenHandler(() => ({ action:'deny' }))
    w.webContents.on('will-navigate', e => e.preventDefault())
    w.on('closed', () => {
      if (win === w) {
        win = null
        dismissed = true
        dismissedIds = new Set(snapshot.pending.map(r => r.request_id))
      }
    })
    w.once('ready-to-show', () => { if (win === w && (snapshot.pending.length || snapshot.error)) w.showInactive() })
    w.loadFile(index).catch(() => {
      if (win === w) { win = null; w.destroy(); console.error('Cannot load Ask window') }
    })
  }
  function hide() {
    const w = win
    win = null
    if (w && !w.isDestroyed()) w.destroy()
  }
  async function poll() {
    let delay = 1500
    try {
      const data = await invoke('pending')
      if (stopped) return
      if (!Array.isArray(data.pending)) throw new Error('Invalid Ask response')
      snapshot = data
      failure = null
      if (!data.pending.length && !data.error) { dismissed = false; dismissedIds.clear(); hide() }
      else if (!win && (!dismissed || data.pending.some(r => !dismissedIds.has(r.request_id)))) show()
      if (data.running) delay = 400
    } catch (e) {
      snapshot = {running:false, pending:[]}
      failure = String(e.message)
      delay = 5000
      if (/HTTP (401|403|429|404)/.test(failure)) {
        console.error('Ask unavailable', failure)
        return
      }
    }
    if (!stopped) timer = setTimeout(poll, delay)
  }
  poll()
  return { show, stop() {
    stopped = true
    clearTimeout(timer)
    hide()
    ipcMain.removeHandler('ask:read')
    ipcMain.removeHandler('ask:decide')
  } }
}

module.exports = { monitor, trusted }

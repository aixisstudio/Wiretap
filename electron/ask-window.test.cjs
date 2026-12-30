const { test } = require('node:test')
const assert = require('node:assert/strict')
const { EventEmitter } = require('node:events')
const { pathToFileURL } = require('node:url')
const { monitor } = require('./ask-window')

test('only the prompt main frame can decide on a current request', async t => {
  const handlers = new Map()
  const ipcMain = {
    handle: (name, fn) => handlers.set(name, fn),
    removeHandler: name => handlers.delete(name)
  }
  const index = __filename
  const mainFrame = { url: pathToFileURL(index).href }
  const sender = Object.assign(new EventEmitter(), { mainFrame, setWindowOpenHandler() {} })
  const event = { sender, senderFrame: mainFrame }
  let closed = false
  class Window extends EventEmitter {
    constructor(options) {
      super()
      assert.equal(options.webPreferences.sandbox, true)
      assert.equal(options.webPreferences.contextIsolation, true)
      assert.equal(options.webPreferences.nodeIntegration, false)
      this.webContents = sender
    }
    async loadFile(file) { assert.equal(file, index) }
    isDestroyed() { return closed }
    destroy() { closed = true }
  }
  const votes = []
  const row = { request_id:'id', process:null, remote_ip:'192.0.2.2', remote_port:443, proto:'TCP' }
  const invoke = async (action, body) => {
    if (action === 'pending') return { running:true, pending:[row] }
    votes.push(body)
    return { ok:true }
  }
  const service = monitor({ index, invoke }, { ipcMain, BrowserWindow:Window })
  t.after(() => service.stop())
  await new Promise(resolve => setImmediate(resolve))
  const read = handlers.get('ask:read')
  const decide = handlers.get('ask:decide')
  assert.throws(() => read({ sender, senderFrame:{ ...mainFrame } }), /Untrusted/)
  await assert.rejects(decide({ ...event, sender:{} }, {}), /Untrusted/)
  assert.equal(read(event).pending.length, 1)
  const input = { request_id:'id', allow:false, once:true, lifetime:'session', all_destinations:false }
  for (const change of [{request_id:'stale'}, {once:false}, {allow:'false'}, {all_destinations:true}]) {
    assert.equal((await decide(event, {...input, ...change})).ok, false)
  }
  assert.equal(votes.length, 0)
  assert.ok((await decide(event, {...input, remote_ip:'192.0.2.7'})).ok)
  assert.deepEqual(votes, [{ ...row, ...input }])
  assert.equal((await decide(event, input)).ok, false)
  service.stop()
  assert.equal(handlers.size, 0)
  assert.ok(closed)
})

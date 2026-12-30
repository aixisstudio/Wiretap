// No API token, URLs or generic IPC / Aucun jeton, URL ou canal générique.
const { contextBridge, ipcRenderer } = require('electron')
contextBridge.exposeInMainWorld('wiretapAsk', {
  read: () => ipcRenderer.invoke('ask:read'),
  decide: body => ipcRenderer.invoke('ask:decide', body),
})

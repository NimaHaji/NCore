const { contextBridge, ipcRenderer } = require('electron')

contextBridge.exposeInMainWorld('electronAPI', {
  selectFile: (kind) => ipcRenderer.invoke('select-file', kind),
  saveFile: (name) => ipcRenderer.invoke('save-file', name),
})

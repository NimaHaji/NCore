const { app, BrowserWindow, dialog, ipcMain, shell } = require('electron')
const { spawn } = require('node:child_process')
const path = require('node:path')

const DEV_URL = 'http://127.0.0.1:5173'
const PROJECT_ROOT = path.join(__dirname, '..', '..')
const BACKEND = path.join(PROJECT_ROOT, 'backend', 'server.py')
const isDev = process.env.VITE_DEV === '1'

let backend = null
let apiBase = 'http://127.0.0.1:8765'

function startBackend() {
  return new Promise((resolve) => {
    const python = process.env.PYTHON || 'python'
    backend = spawn(python, ['-X', 'utf8', BACKEND, '--port', '0'], {
      cwd: PROJECT_ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    })

    let buffer = ''
    const timer = setTimeout(resolve, 10000)
    backend.stdout.on('data', (chunk) => {
      buffer += chunk.toString()
      const match = buffer.match(/API_PORT=(\d+)/)
      if (match) {
        apiBase = `http://127.0.0.1:${match[1]}`
        clearTimeout(timer)
        resolve()
      }
    })
    backend.stderr.on('data', (chunk) => {
      process.stderr.write(`[backend] ${chunk}`)
    })
    backend.on('exit', () => clearTimeout(timer))
  })
}

function withApi(target) {
  const url = new URL(target)
  url.searchParams.set('api', apiBase)
  return url.toString()
}

function createWindow() {
  const win = new BrowserWindow({
    width: 1120,
    height: 780,
    minWidth: 880,
    minHeight: 620,
    title: 'NCore',
    backgroundColor: '#101113',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      nodeIntegration: false,
      contextIsolation: true,
    },
  })

  if (isDev) {
    win.loadURL(withApi(DEV_URL))
  } else {
    const file = path.join(__dirname, '..', 'dist', 'index.html')
    win.loadFile(file, { query: { api: apiBase } })
  }

  win.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url)
    return { action: 'deny' }
  })
}

ipcMain.handle('select-file', async (_event, kind = 'all') => {
  const extensions =
    kind === 'npvt' ? ['npvt'] : kind === 'npvs' ? ['npvs'] : ['npvt', 'npvs', 'txt', 'json']
  const result = await dialog.showOpenDialog({
    properties: ['openFile'],
    filters: [
      { name: kind === 'all' ? 'NPV configs' : `فایل ${kind}`, extensions },
      { name: 'All files', extensions: ['*'] },
    ],
  })
  return result.canceled || !result.filePaths.length ? null : result.filePaths[0]
})

ipcMain.handle('save-file', async (_event, name = 'configs.txt') => {
  const result = await dialog.showSaveDialog({ defaultPath: name })
  return result.canceled ? null : result.filePath
})

app.whenReady().then(async () => {
  await startBackend()
  createWindow()
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow()
  })
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})

app.on('will-quit', () => {
  if (backend && !backend.killed) backend.kill()
})

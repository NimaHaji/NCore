const base =
  new URLSearchParams(window.location.search).get('api') ||
  'http://127.0.0.1:8765'

export async function api(path, body) {
  const options = { method: body === undefined ? 'GET' : 'POST' }
  if (body !== undefined) {
    options.headers = { 'Content-Type': 'application/json' }
    options.body = JSON.stringify(body)
  }
  const response = await fetch(base + path, options)
  const data = await response.json().catch(() => ({}))
  if (!response.ok || data.error) throw new Error(data.error || `HTTP ${response.status}`)
  return data
}

export function electronAPI() {
  return typeof window !== 'undefined' ? window.electronAPI : undefined
}

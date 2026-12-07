import { useEffect, useState } from 'react'
import { api } from './api.js'

function Svg({ children, ...props }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" {...props}>
      {children}
    </svg>
  )
}

const PowerIcon = (p) => <Svg {...p}><path d="M12 3v9" /><path d="M6.3 6.3a8 8 0 1 0 11.4 0" /></Svg>
const ListIcon = (p) => <Svg {...p}><path d="M8 6h13M8 12h13M8 18h13" /><circle cx="3.5" cy="6" r="1" fill="currentColor" stroke="none" /><circle cx="3.5" cy="12" r="1" fill="currentColor" stroke="none" /><circle cx="3.5" cy="18" r="1" fill="currentColor" stroke="none" /></Svg>
const SwapIcon = (p) => <Svg {...p}><path d="M4 8h13l-3-3" /><path d="M20 16H7l3 3" /></Svg>
const RssIcon = (p) => <Svg {...p}><circle cx="5" cy="19" r="1.6" fill="currentColor" stroke="none" /><path d="M4 10a10 10 0 0 1 10 10" /><path d="M4 4a16 16 0 0 1 16 16" /></Svg>
const FolderIcon = (p) => <Svg {...p}><path d="M3 7h6l2 2h10v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" /></Svg>
const PingIcon = (p) => <Svg {...p}><path d="M12 20a8 8 0 1 0-8-8" /><path d="M12 16a4 4 0 1 0-4-4" /><circle cx="12" cy="12" r="1" fill="currentColor" stroke="none" /></Svg>
const DownloadIcon = (p) => <Svg {...p}><path d="M12 3v12" /><path d="M7 10l5 5 5-5" /><path d="M5 20h14" /></Svg>
const UploadIcon = (p) => <Svg {...p}><path d="M12 20V8" /><path d="M7 13l5-5 5 5" /><path d="M5 4h14" /></Svg>
const ShareIcon = (p) => <Svg {...p}><path d="M12 16V4" /><path d="M8 8l4-4 4 4" /><path d="M5 14v5h14v-5" /></Svg>
const CopyIcon = (p) => <Svg {...p}><rect x="8" y="8" width="12" height="12" rx="2" /><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2" /></Svg>
const AddLinkIcon = (p) => <Svg {...p}><path d="M10 13a5 5 0 0 0 7 0l2-2a5 5 0 0 0-7-7l-1 1" /><path d="M14 11a5 5 0 0 0-7 0l-2 2a5 5 0 0 0 7 7l1-1" /><path d="M12 5v14" /></Svg>
const RefreshIcon = (p) => <Svg {...p}><path d="M20 12a8 8 0 0 1-14 5" /><path d="M4 12a8 8 0 0 1 14-5" /><path d="M18 4v4h-4" /><path d="M6 20v-4h4" /></Svg>
const DeleteIcon = (p) => <Svg {...p}><path d="M4 7h16" /><path d="M9 7V4h6v3" /><path d="M6 7l1 13h10l1-13" /></Svg>
const PlusIcon = (p) => <Svg {...p}><path d="M12 5v14" /><path d="M5 12h14" /></Svg>
const ClipboardIcon = (p) => <Svg {...p}><rect x="6" y="4" width="12" height="16" rx="2" /><path d="M9 4V3h6v1" /><path d="M9 10h6M9 14h6" /></Svg>

const TABS = [
  { id: 'connect', label: 'اتصال', icon: PowerIcon },
  { id: 'configs', label: 'کانفیگ‌ها', icon: ListIcon },
  { id: 'convert', label: 'تبدیل', icon: SwapIcon },
]

const EMPTY = {
  connected: false,
  connecting: false,
  pingRunning: false,
  speedRunning: false,
  selected: null,
  loadedName: '',
  groupTitle: null,
  groupSubId: null,
  servers: [],
  uris: [],
  subPing: {},
  statusKind: 'idle',
  statusText: 'برای شروع یک فایل انتخاب کنید',
  steps: [],
  downRate: '0 KB/s',
  upRate: '0 KB/s',
  sortKey: 'default',
  subs: [],
  socks: '127.0.0.1:10808',
  http: '127.0.0.1:10809',
}

const STEP_MARKS = ['○', '●', '✓', '✗']

function RateTile({ icon: Icon, title, value, color }) {
  return (
    <div className="rate-tile">
      <Icon style={{ width: 18, height: 18, color }} />
      <div>
        <div className="rate-label">{title}</div>
        <div className="rate-value" style={{ color }}>{value}</div>
      </div>
    </div>
  )
}

function ConnectView({ s, call }) {
  const selected = s.selected == null ? null : s.servers.find((row) => row.index === s.selected)
  return (
    <div className="view connect-view">
      <div className="hero-card">
        <div className="hero-name">{selected ? selected.name : 'کانفیگی انتخاب نشده'}</div>
        <div className="hero-desc">
          {selected ? `${selected.protocol} ${selected.address}:${selected.port}` : ''}
        </div>
        <div className="power-stack">
          <div className={`power-ring${s.connecting ? ' is-on' : ''}`} />
          <div
            className={`power-circle${s.connected ? ' is-connected' : ''}`}
            onClick={() => call('/api/connect', {})}
          >
            <PowerIcon className="power-icon" />
          </div>
        </div>
        <div className="rates">
          <RateTile icon={DownloadIcon} title="دانلود" value={s.downRate} color="#4ade80" />
          <RateTile icon={UploadIcon} title="آپلود" value={s.upRate} color="#ff5c5c" />
        </div>
        <div className={`status-text status-${s.statusKind}`}>{s.statusText}</div>
        <div className="steps" hidden={!s.steps.length}>
          {s.steps.map((state, i) => (
            <div key={i}>{STEP_MARKS[state]} {'بررسی / دانلود هسته xray,آمادهسازی کانفیگ,اجرای هسته,تست تونل,تنظیم پروکسی سیستم'.split(',')[i]}</div>
          ))}
        </div>
      </div>
      <div className="proxy-caption">
        پروکسی محلی هنگام اتصال: &nbsp;SOCKS {s.socks} &nbsp;·&nbsp; HTTP {s.http}
      </div>
    </div>
  )
}

function ConfigsView({ s, call }) {
  const [pass, setPass] = useState('')
  const [showAdd, setShowAdd] = useState(false)
  const [linkMode, setLinkMode] = useState(false)
  const [linkValue, setLinkValue] = useState('')
  const [subName, setSubName] = useState('')
  const [collapsed, setCollapsed] = useState(false)

  useEffect(() => {
    setCollapsed(false)
  }, [s.groupSubId])

  const pickFile = async () => {
    const path = await window.electronAPI?.selectFile()
    if (path) call('/api/file/load', { path, passphrase: pass })
  }

  const addFile = async (kind) => {
    const path = await window.electronAPI?.selectFile(kind)
    if (path) call('/api/file/load', { path, passphrase: pass })
    setShowAdd(false)
  }

  const addLink = async () => {
    if (!linkValue.trim()) return
    const added = await call('/api/subs/add', {
      source: linkValue.trim(),
      name: subName.trim(),
      passphrase: '',
    })
    if (added && added.id) {
      await call('/api/subs/group', { id: added.id })
    }
    setLinkValue('')
    setSubName('')
    setLinkMode(false)
    setShowAdd(false)
  }

  const addClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText()
      call('/api/config/load-text', { text })
    } catch (err) {
      console.error(err)
    }
    setShowAdd(false)
  }

  const closeModal = () => {
    setShowAdd(false)
    setLinkMode(false)
    setSubName('')
  }

  return (
    <div className="view">
      <div className="row">
        <button type="button" className="btn btn-tonal" onClick={pickFile}><FolderIcon />انتخاب فایل</button>
        <span className="file-label">
          {s.loadedName ? `${s.loadedName}  ·  ${s.servers.length} کانفیگ` : 'هنوز فایلی انتخاب نشده'}
        </span>
        <input className="field pass" type="password" value={pass} placeholder="رمز فایل (اختیاری)" onChange={(e) => setPass(e.target.value)} />
      </div>
      <div className="row">
        <span className="count">کانفیگ‌ها ({s.servers.length})</span>
        <span className="spacer" />
        <button type="button" className="btn btn-tonal" disabled={!s.servers.length || s.speedRunning} onClick={() => call('/api/ping', {})}>
          <PingIcon />{s.pingRunning ? 'لغو تست' : 'پینگ واقعی'}
        </button>
        <button type="button" className="btn btn-tonal" disabled={!s.servers.length || s.pingRunning} onClick={() => call('/api/speed', {})}>
          <DownloadIcon />{s.speedRunning ? 'لغو تست' : 'تست سرعت'}
        </button>
        <select className="select" value={s.sortKey} onChange={(e) => call('/api/settings/sort', { key: e.target.value })}>
          <option value="default">پیشفرض</option>
          <option value="speed">سریعترین دانلود</option>
          <option value="ping">کمترین پینگ واقعی</option>
          <option value="name">نام</option>
        </select>
      </div>
      {s.groupTitle && (
        <div className="group-header">
          <button
            type="button"
            className="collapse-btn"
            title="باز / بسته"
            onClick={() => setCollapsed((value) => !value)}
          >
            {collapsed ? '▸' : '▾'}
          </button>
          <span className="group-title">{s.groupTitle}</span>
          <span className="spacer" />
          {s.servers.length > 0 && <span className="group-count">{s.servers.length}</span>}
          <button
            type="button"
            className="mini-btn icon"
            title="پینگ"
            onClick={() => call('/api/subs/ping', { id: s.groupSubId })}
          >
            <PingIcon />
          </button>
          <button
            type="button"
            className="mini-btn icon"
            title="رفرش و لود کانفیگها"
            onClick={() => {
              call('/api/subs/load', { id: s.groupSubId })
              setCollapsed(false)
            }}
          >
            <RefreshIcon />
          </button>
        </div>
      )}
      <div className="list" hidden={!!s.groupTitle && collapsed}>
        {s.servers.map((row) => (
          <div
            key={row.index}
            className={`config-row${s.selected === row.index ? ' is-selected' : ''}`}
            onClick={() => call('/api/select', { index: row.index })}
          >
            <div className="config-name">{row.name}</div>
            <div className="config-meta">{row.protocol} · {row.address}:{row.port} · {row.network}/{row.security}</div>
            <div className="config-badges">
              {row.ping != null && <span className="badge">پینگ {Math.round(row.ping)} ms</span>}
              {row.speed != null && <span className="badge">{row.speed.toFixed(1)} Mbps</span>}
            </div>
          </div>
        ))}
      </div>

      <button type="button" className="fab" onClick={() => setShowAdd(true)} title="افزودن کانفیگ">
        <PlusIcon />
      </button>

      {showAdd && (
        <div className="modal-overlay" onMouseDown={(e) => { if (e.target === e.currentTarget) closeModal() }}>
          <div className="modal">
            <div className="modal-head">
              <h3>افزودن و مدیریت کانفیگها</h3>
              <button type="button" className="modal-close" onClick={closeModal}>×</button>
            </div>
            {linkMode ? (
              <div className="modal-form">
                <input
                  className="field grow"
                  autoFocus
                  value={linkValue}
                  placeholder="لینک ساب"
                  onChange={(e) => setLinkValue(e.target.value)}
                />
                <input
                  className="field grow"
                  value={subName}
                  placeholder="نام ساب (اختیاری)"
                  onChange={(e) => setSubName(e.target.value)}
                />
                <div className="row">
                  <button type="button" className="btn btn-tonal" onClick={() => setLinkMode(false)}>بازگشت</button>
                  <button type="button" className="btn btn-filled" onClick={addLink}>افزودن لینک</button>
                </div>
              </div>
            ) : (
              <>
                <div className="modal-section-title">افزودن</div>
                <div className="modal-options">
                  <button type="button" onClick={() => addFile('npvt')}><FolderIcon /><span>فایل npvt</span></button>
                  <button type="button" onClick={() => addFile('npvs')}><FolderIcon /><span>فایل npvs</span></button>
                  <button type="button" onClick={() => setLinkMode(true)}><AddLinkIcon /><span>لینک ساب</span></button>
                  <button type="button" onClick={addClipboard}><ClipboardIcon /><span>کپی از کلیپ بورد</span></button>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  )
}

function ConvertView({ s, call }) {
  const save = async () => {
    const path = await window.electronAPI?.saveFile('configs.txt')
    if (path) call('/api/export', { path })
  }
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(s.uris.join('\n'))
    } catch (err) {
      console.error(err)
    }
  }
  return (
    <div className="view">
      <div className="row">
        <button type="button" className="btn btn-filled" disabled={!s.uris.length} onClick={save}><ShareIcon />استخراج و ذخیره</button>
        <button type="button" className="btn btn-outline" disabled={!s.uris.length} onClick={copy}><CopyIcon />کپی همه</button>
      </div>
      <div className="summary">{s.uris.length ? `${s.uris.length} کانفیگ قابل تبدیل` : ''}</div>
      <div className="list uri-list" hidden={!s.uris.length}>
        {s.uris.map((uri, i) => <div key={i} className="uri-row">{uri}</div>)}
      </div>
    </div>
  )
}


export default function App() {
  const [active, setActive] = useState('connect')
  const [state, setState] = useState(EMPTY)

  useEffect(() => {
    let alive = true
    const load = () => {
      api('/api/state')
        .then((data) => alive && setState(data))
        .catch(() => {})
    }
    load()
    const timer = setInterval(load, 700)
    return () => {
      alive = false
      clearInterval(timer)
    }
  }, [])

  const call = (path, body) =>
    api(path, body).catch((err) => {
      console.error(err)
      return null
    })

  const chipText = state.connected ? 'متصل' : state.connecting ? 'در حال اتصال' : state.statusKind === 'error' ? 'خطا' : 'آماده'

  return (
    <div className="app">
      <header className="appbar">
        <h1>NCore</h1>
        <div className="status-chip">
          <span className={`dot dot-${state.statusKind}`} />
          <span>{chipText}</span>
        </div>
      </header>
      <nav className="tabbar">
        {TABS.map((tab) => {
          const TabIcon = tab.icon
          return (
            <button
              key={tab.id}
              type="button"
              className={`tab${tab.id === active ? ' is-active' : ''}`}
              onClick={() => setActive(tab.id)}
            >
              <TabIcon />
              <span>{tab.label}</span>
            </button>
          )
        })}
      </nav>
      <div className="views">
        {active === 'connect' && <ConnectView s={state} call={call} />}
        {active === 'configs' && <ConfigsView s={state} call={call} />}
        {active === 'convert' && <ConvertView s={state} call={call} />}
      </div>
    </div>
  )
}

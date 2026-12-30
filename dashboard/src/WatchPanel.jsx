import { useEffect, useState } from 'react'
import { getInterfaces, getWatch, setWatch } from './api.js'

const REFRESH_MS = 1500

export default function WatchPanel() {
  const [interfaces, setInterfaces] = useState([])
  const [selected, setSelected] = useState('')
  const [status, setStatus] = useState(null)
  const [busy, setBusy] = useState(false)
  const [offline, setOffline] = useState('')
  const [error, setError] = useState('')

  // Keep asking the API for new alerts. Load the interface list once it answers.
  useEffect(() => {
    let timer
    let stopped = false
    let loaded = false
    async function refresh() {
      try {
        const latest = await getWatch()
        if (!loaded) {
          const list = await getInterfaces()
          if (stopped) return
          const first = list.find((item) => item.ip === '127.0.0.1') ?? list[0]
          setInterfaces(list)
          setSelected(String(latest.interface ?? first?.index ?? ''))
          loaded = true
        }
        if (stopped) return
        setStatus(latest)
        setOffline('')
      } catch (problem) {
        if (stopped) return
        setStatus(null)
        setOffline(problem.message)
      }
      timer = setTimeout(refresh, REFRESH_MS)
    }
    refresh()
    return () => {
      stopped = true
      clearTimeout(timer)
    }
  }, [])

  async function toggle() {
    setBusy(true)
    setError('')
    try {
      setStatus(await setWatch(status.watching ? null : Number(selected)))
    } catch (problem) {
      setError(problem.message)
    } finally {
      setBusy(false)
    }
  }

  const watching = status?.watching ?? false
  const alerts = status?.alerts ?? []

  return (
    <section className="watch" aria-labelledby="watch-title">
      <h2 id="watch-title">Catch them doing it</h2>
      <div className="controls">
        <label>
          Network
          <select value={selected} disabled={watching || !interfaces.length}
            onChange={(event) => setSelected(event.target.value)}>
            {interfaces.map((item) => (
              <option key={item.index} value={item.index}>{item.name} ({item.ip})</option>
            ))}
          </select>
        </label>
        <button onClick={toggle} disabled={busy || !status || !selected}>
          {watching ? 'Stop watching' : 'Start watching'}
        </button>
      </div>

      {(offline || error) && <p className="error" role="alert">{offline || error}</p>}
      {status && (
        <p className="summary">
          {watching
            ? <><strong>Watching.</strong> {status.packets.toLocaleString()} connection attempts checked</>
            : 'Not watching. Attacks will go unnoticed.'}
        </p>
      )}

      <ol className="alerts" aria-live="polite" aria-label="Alerts">
        {alerts.map((alert) => (
          <li key={alert.time + alert.message}>
            <time dateTime={alert.time}>{new Date(alert.time).toLocaleTimeString()}</time>
            <p className="kind">{alert.kind === 'PORT SCAN' ? 'Port scan' : 'Address changed device'}</p>
            <p>{alert.message}</p>
          </li>
        ))}
      </ol>
      {watching && !alerts.length && (
        <p className="empty">No attacks seen yet. Run a scan on this computer to test it.</p>
      )}
    </section>
  )
}

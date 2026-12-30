import { useState } from 'react'
import { scan } from './api.js'
import PortMap from './PortMap.jsx'
import Vulnerabilities from './Vulnerabilities.jsx'

export default function ScanPanel() {
  const [target, setTarget] = useState('127.0.0.1')
  const [ports, setPorts] = useState('1-1024')
  const [scanning, setScanning] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')

  async function handleSubmit(event) {
    event.preventDefault()
    setScanning(true)
    setError('')
    try {
      const data = await scan(target.trim(), ports.trim())
      setResult({ ...data, ports: ports.trim(), id: Date.now() })
    } catch (problem) {
      setResult(null)
      setError(problem.message)
    } finally {
      setScanning(false)
    }
  }

  return (
    <section className="scan" aria-labelledby="scan-title">
      <h1>CYRNEX</h1>
      <h2 id="scan-title">See what an attacker sees</h2>

      <form onSubmit={handleSubmit}>
        <label>
          Target
          <input value={target} onChange={(event) => setTarget(event.target.value)}
            required maxLength={253} spellCheck={false} />
        </label>
        <label>
          Ports
          <input value={ports} onChange={(event) => setPorts(event.target.value)}
            required maxLength={500} spellCheck={false} />
        </label>
        <button disabled={scanning}>{scanning ? 'Scanning…' : 'Scan'}</button>
      </form>
      <p className="hint">Only scan systems you own or have permission to test.</p>

      {error && <p className="error" role="alert">{error}</p>}
      {result && <Results key={result.id} result={result} faded={scanning} />}
    </section>
  )
}

function Results({ result, faded }) {
  const { services } = result
  return (
    <div className={faded ? 'results faded' : 'results'}>
      <p className="summary" role="status">
        <strong>{services.length} open</strong> of {result.ports_scanned.toLocaleString()} ports
        on {result.target}, scanned in {result.seconds} seconds
      </p>
      <PortMap ports={result.ports} open={services.map((service) => service.port)} />
      <ul className="services">
        {services.map((service) => (
          <li key={service.port}>
            <span className="port">{service.port}</span>
            <div>
              <p className="service-name">
                {service.name}
                {!service.confirmed && <span className="guess"> guessed from the port number</span>}
              </p>
              {service.version && <p>{service.version}</p>}
              {service.version && <Vulnerabilities version={service.version} />}
            </div>
          </li>
        ))}
      </ul>
    </div>
  )
}

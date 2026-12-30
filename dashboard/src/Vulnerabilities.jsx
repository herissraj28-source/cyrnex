import { useState } from 'react'
import { findVulns } from './api.js'

const SHOWN = 5

export default function Vulnerabilities({ version }) {
  const [report, setReport] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  async function handleClick() {
    setLoading(true)
    setError('')
    try {
      setReport(await findVulns(version))
    } catch (problem) {
      setError(problem.message)
    } finally {
      setLoading(false)
    }
  }

  if (report?.length === 0) return <p className="hint">CYRNEX can't check CVEs for this software yet.</p>
  if (report) return report.map((item) => <Product key={item.product} {...item} />)
  return (
    <>
      <button className="quiet" onClick={handleClick} disabled={loading}>
        {loading ? 'Checking, this can take a while…' : 'Check for CVEs'}
      </button>
      {error && <p className="error" role="alert">{error}</p>}
    </>
  )
}

function Product({ product, version, cves }) {
  const [showAll, setShowAll] = useState(false)
  const visible = showAll ? cves : cves.slice(0, SHOWN)
  return (
    <div className="cves">
      <p>
        <strong>{cves.length} possible CVEs</strong> for {product} {version}.
        Matched by version only, so check each one.
      </p>
      <ul>
        {visible.map((cve) => (
          <li key={cve.id}>
            <span className={`score ${cve.severity.toLowerCase()}`}>
              {cve.score ? cve.score.toFixed(1) : '?'}
            </span>
            <div>
              <a href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`}
                target="_blank" rel="noreferrer">{cve.id}</a>
              <span className="severity"> {cve.severity.toLowerCase()}</span>
              <p className="clamp">{cve.summary}</p>
            </div>
          </li>
        ))}
      </ul>
      {cves.length > SHOWN && (
        <button className="quiet" onClick={() => setShowAll(!showAll)}>
          {showAll ? 'Show fewer' : `Show all ${cves.length}`}
        </button>
      )}
    </div>
  )
}

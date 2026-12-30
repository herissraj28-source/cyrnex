// All calls to the CYRNEX Python API go through here.
async function call(method, path, body) {
  let response
  try {
    response = await fetch(`/api${path}`, {
      method,
      headers: body ? { 'Content-Type': 'application/json' } : {},
      body: body && JSON.stringify(body),
    })
  } catch {
    throw new Error('The dashboard server is not running.')
  }
  const data = await response.json().catch(() => null)
  if (response.ok) return data
  if (typeof data?.detail === 'string') throw new Error(data.detail)
  if (data) throw new Error('Check the values you entered.')
  throw new Error('The CYRNEX API is not running. Start it with: .venv\\Scripts\\python -m cyrnex.api')
}

export const getInterfaces = () => call('GET', '/interfaces')
export const getWatch = () => call('GET', '/watch')
export const setWatch = (index) => call('PUT', '/watch', { interface: index })
export const scan = (target, ports) => call('POST', '/scan', { target, ports })
export const findVulns = (version) => call('POST', '/vulns', { version })

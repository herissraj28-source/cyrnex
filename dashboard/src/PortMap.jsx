const MAX_CELLS = 1200

// Turn '22,80,8000-8010' into a sorted list of port numbers.
function listPorts(text) {
  const ports = new Set()
  for (const part of text.split(',')) {
    const [start, end = start] = part.split('-').map(Number)
    for (let port = start; port <= end; port++) ports.add(port)
  }
  return [...ports].sort((a, b) => a - b)
}

// One square per scanned port. Large scans share squares between ports.
export default function PortMap({ ports, open }) {
  const list = listPorts(ports)
  const perCell = Math.ceil(list.length / MAX_CELLS)
  const openPorts = new Set(open)
  const cells = []
  for (let index = 0; index < list.length; index += perCell) {
    const group = list.slice(index, index + perCell)
    const found = group.filter((port) => openPorts.has(port))
    cells.push({ first: group[0], last: group.at(-1), found })
  }

  return (
    <figure className="port-map">
      <div className="cells" aria-hidden="true">
        {cells.map(({ first, last, found }) => (
          <i key={first} className={found.length ? 'open' : undefined}
            title={found.length ? `Open: ${found.join(', ')}`
              : first === last ? `Port ${first}` : `Ports ${first} to ${last}`} />
        ))}
      </div>
      <figcaption>
        {perCell === 1 ? 'Each square is one port.' : `Each square is ${perCell} ports.`} Blue is open.
      </figcaption>
    </figure>
  )
}

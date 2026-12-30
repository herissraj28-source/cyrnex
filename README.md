\# CYRNEX



A network security toolkit that shows both sides of an attack. It scans a machine the way an attacker would, and watches network traffic to catch scans as they happen.



!\[CYRNEX dashboard showing a port map on the left and live port scan alerts on the right](docs/dashboard.png)



\## What it does



\- \*\*Port scanner:\*\* checks up to 200 ports at once using `asyncio`.

\- \*\*Service detection:\*\* reads each service's own greeting to identify it, instead of trusting the port number.

\- \*\*CVE lookup:\*\* matches detected versions against the US National Vulnerability Database (NVD).

\- \*\*DNS and registration lookup:\*\* shows DNS records, the registrar and who runs the network.

\- \*\*Traffic analyzer:\*\* captures live packets and alerts on port scans and possible ARP spoofing.

\- \*\*Dashboard:\*\* brings scanning, CVEs and live alerts together in React.



!\[A list of possible CVEs for nginx 1.24.0, sorted by severity score](docs/cves.png)



\## How it fits together



```mermaid

flowchart LR

&#x20;   A\[React dashboard] --> B\[FastAPI, local only]

&#x20;   B --> C\[Port scanner]

&#x20;   C --> D\[Service detection]

&#x20;   B --> E\[CVE lookup]

&#x20;   E --> F\[(NVD)]

&#x20;   B --> G\[Traffic analyzer]

&#x20;   G --> H\[Npcap]

```



\## Setup



You need Windows, Python 3.13 or newer, Node.js 22.12 or newer, and \[Npcap](https://npcap.com/#download).



```powershell

git clone https://github.com/herissraj28-source/cyrnex.git

cd cyrnex

python -m venv .venv

.venv\\Scripts\\python -m pip install -r requirements.txt

```



\## Run the dashboard



Start the API:



```powershell

.venv\\Scripts\\python -m cyrnex.api

```



In a second window, start the dashboard and open http://127.0.0.1:5173:



```powershell

cd dashboard

npm.cmd install

npm.cmd run dev

```



\## Use it from the command line



```powershell

\# Scan ports and look up CVEs for the versions found

.venv\\Scripts\\python -m cyrnex.scanner 127.0.0.1 -p 1-1024,8000 --vulns



\# Look up a domain

.venv\\Scripts\\python -m cyrnex.lookup github.com



\# Check one software version for CVEs

.venv\\Scripts\\python -m cyrnex.vulns "nginx/1.24.0"



\# Watch for attacks on network interface 1

.venv\\Scripts\\python -m cyrnex.watch -i 1

```



\## Design decisions



\- \*\*The API only accepts connections from the same computer.\*\* If it were open to the network, anyone who reached it could use it to scan other machines.

\- \*\*Text from scanned servers is cleaned before it is shown.\*\* A hostile server could otherwise send control codes that change what appears in the terminal.

\- \*\*CVE version matching runs locally.\*\* CYRNEX downloads a product's CVEs once, then compares version ranges itself. This keeps requests to NVD low and makes the matching easy to test.



\## Known limits



\- \*\*CVE matches are possibilities, not proof.\*\* Linux distributions often fix bugs without changing the version number, and some CVEs only apply when a certain feature is on.

\- \*\*Servers can lie.\*\* CYRNEX believes the version a server reports.

\- \*\*Slow scans go unnoticed.\*\* An alert needs more than 15 different ports within 10 seconds.

\- \*\*The analyzer checks IPv4 connection attempts only.\*\* It does not detect IPv6 or UDP scans.



\## Tests



```powershell

.venv\\Scripts\\python -m pip install pytest

.venv\\Scripts\\python -m pytest

```



\## Responsible use



Only scan or monitor systems and networks you own or have permission to test.


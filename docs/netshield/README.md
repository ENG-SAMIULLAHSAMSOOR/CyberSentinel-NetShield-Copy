# CyberSentinel NetShield

**Local Windows firewall visibility and security operations workspace**  
Maintainer: Samiullah Samsoor · Release candidate v1.0

NetShield brings native firewall configuration, sampled network activity, SOC findings, threat intelligence, and audit evidence into a unified, read-only dashboard. Separately launched controlled labs validate selected enforcement mechanisms without claiming full production next-generation firewall capabilities.

## Architecture

```mermaid
flowchart TD
    W["Windows Firewall and network telemetry"] --> C["PowerShell collectors"]
    E["Windows Security audit events"] --> C
    S["CyberSentinel SOC collector"] --> D["Local SOC database"]
    T["Configured threat intelligence importer"] --> D
    C --> A["NetShield Python API"]
    D --> A
    L["Controlled lab evidence"] --> A
    A -->|"Localhost + bearer token"| U["Browser dashboard"]
    U --> R["PDF preview, CSV and hashed JSON"]
```

Windows Firewall remains the enforcement engine. The dashboard does not automatically modify production firewall rules or block traffic.

## Capabilities

| Workspace | Capabilities |
|---|---|
| Overview | Firewall configuration and native logged traffic |
| Policy | Security rules, NAT evidence, address filters and network profiles |
| Protection | SOC findings, controlled intrusion and application labs, DNS/web evidence, IP/CIDR reputation |
| Network | Interface counters, TCP/UDP endpoints, VPN profile and adapter inventory |
| Operations | Threat investigation, multisource reporting, Windows Security audit records and exports |

## Prerequisites

- Windows host with Windows Firewall and PowerShell.
- Administrator PowerShell for native telemetry collection and the launcher.
- Python environment located at `.venv-detection` in the repository root.
- CyberSentinel local SOC setup and existing private access token; some evidence relies on the live collector and its database.
- WSL2 Ubuntu and the relevant dependencies for optional isolated Linux enforcement labs. The dashboard itself does not require a running lab.

These instructions assume the parent CyberSentinel environment has been set up. Follow its existing setup documentation before starting NetShield. Clean installation on a second Windows environment is a release gate.

## Launch NetShield

From an elevated PowerShell terminal at the repository root:

```powershell
powershell.exe -ExecutionPolicy Bypass -File ".\cybersentinel\modules\netshield\Start-NetShield-Live.ps1"
```

Open <http://127.0.0.1:8772/?live=1>. To copy the existing local access token without printing it:

```powershell
(Get-Content "$env:LOCALAPPDATA\CyberSentinel\soc-dashboard.token" -Raw).Trim() | Set-Clipboard
```

Paste the token into the login form. Never commit the token file, event logs, local runtime database, private keys, or unsanitized exports.

The live SOC collector is separate. Start it only if needed, with the parent project's Python environment active:

```powershell
powershell.exe -ExecutionPolicy Bypass -File ".\cybersentinel\modules\live_monitor\collect.ps1" -Continuous -Interval 30
```

The host dashboard does not install or configure production enforcement automatically. Optional lab runners and logging configuration must be reviewed before execution.

## Validation evidence

Observed on the development Windows host on 6 December 2026:

| Test | Observed result |
|---|---|
| NetShield Python regression suite | 29/29 passed |
| Full CyberSentinel working-tree Python suite | 157/157 passed; this included uncommitted development files |
| Live listener | 127.0.0.1:8772 |
| Protected API | HTTP 401 without token; HTTP 200 with valid token |
| Isolated NAT lab | SNAT/PAT and DNAT verified; cleanup complete |
| Address and zone lab | Trusted traffic allowed, restricted and guest traffic dropped |
| HTTP IDS/IPS prototype | 4/4 verified |
| Application enforcement | 5/5 verified |
| Reputation firewall primitive | 5/5 passed in isolated lab |
| Reputation correlation and pipeline | 8/8 and 6/6 passed using temporary databases |
| Audit | Rule creation 4946 and deletion 4948 recorded; audit context 4719 also observed |
| JSON export | Exported payload SHA-256 matched its embedded digest |
| Audit CSV | Three expected native audit records imported |
| Report preview | Two-page browser print preview; six readable sources |
| Gitleaks history screening | 127 inherited matches traced to public upstream content; no findings attributed to the two new feature commits |

Reproduce the NetShield tests from the repository root:

```powershell
& ".\.venv-detection\Scripts\python.exe" -m unittest discover -s cybersentinel/tests -p "test_netshield*.py" -v
```

Test the broader Python suite separately:

```powershell
& ".\.venv-detection\Scripts\python.exe" -m unittest discover -s cybersentinel/tests -p "test_*.py" -v
```

A successful test result is evidence for those cases only, not an independent penetration test or a guarantee of security.

## Screenshot guidance

For a portfolio demonstration, capture the firewall dashboard, IDS/IPS lab, reputation overview, sessions, and audit/report pages with authorized example or lab data. Redact access tokens, device and account identifiers, real network addresses, private file paths, audit record IDs, and retained evidence from real systems. Do not publish raw operational exports or fabricate detection results. Sanitized screenshots are pending review.

## Scope and limitations

- NetShield is a host-monitoring and investigation console, not a standalone production NGFW.
- No automatic production blocking is enabled in the validated scope.
- Findings are heuristic signals, not confirmed intrusions. Zero matches does not establish that a host is safe.
- Native Windows filter scopes and socket records do not prove firewall rule hits, traffic direction, packet paths or VPN encryption.
- Audit evidence depends on configured Windows logging, selected event IDs, bounded sampling and retention.
- VPN discovery was demonstrated; an active encrypted VPN tunnel was not independently verified.
- The DNS/web dashboard exists, but a final live lab result is not established in the recorded validation.
- A checksum verifies payload consistency with the stored digest, not authenticity or signer identity.
- The release branch requires clean-checkout testing, dependency review and sanitized publication evidence. The full live development environment contains additional uncommitted features.

## Attribution and license

CyberSentinel is based on the open-source [Signalith](https://github.com/jrsamsanchez/Signalith) project. Preserve the repository's upstream [LICENSE](../../LICENSE), [NOTICE](../../NOTICE), copyright statements and third-party attribution. Source additions and modifications for NetShield are maintained separately from the upstream product. No endorsement by the upstream maintainer or third-party providers is implied.

Do not bundle live threat intelligence provider data or private evidence. Check applicable terms before redistributing external feed data.

## Release status

Local release candidate and first repository upload completed. Verify repository visibility and keep it private during review. Clean-checkout verification, independent security assessment, dependency review and sanitized public screenshots remain outstanding.

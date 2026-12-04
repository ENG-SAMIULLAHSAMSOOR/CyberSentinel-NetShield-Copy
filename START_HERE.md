# CyberSentinel — local development baseline

Extract the entire ZIP, open CyberSentinel in VS Code, and open a PowerShell terminal. Docker Desktop must be running. Review upstream docs/docker.md and deploy/docker/Dockerfile before executing. Build from source, not the upstream release image.

```powershell
.\scripts\cybersentinel.ps1 -Action Check
.\scripts\cybersentinel.ps1 -Action Start
.\scripts\cybersentinel.ps1 -Action Status
.\scripts\cybersentinel.ps1 -Action Password
```

Open https://localhost:9000 and sign in as `signalithadmin`. Follow docs/https.md to verify and trust the local certificate. Never share the generated password. To stop without deleting data: `.\scripts\cybersentinel.ps1 -Action Stop`.

The upstream source, detection packs and existing UI remain intact except for the browser title and local port configuration. The project is not yet runtime-tested. Do not expose to the internet or install agents on systems without permission. Review upstream outbound connections and disable unnecessary integrations. No APIShield/NetShield connector has been implemented yet.

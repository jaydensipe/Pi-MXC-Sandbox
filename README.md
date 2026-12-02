# Pi-MXC-Sandbox

Windows 11 MXC (`@microsoft/mxc-sdk`) sandboxing extension for Pi (`@earendil-works/pi-coding-agent`).

## Backends

| Backend | Default for | Shell | Containment |
|---|---|---|---|
| `isolation_session` | Normal read-write sessions | Real Git Bash (`bash`) + sandboxed `powershell` | Ephemeral standard Windows user + isolated session; kernel-blocks `%USERPROFILE%` and `C:\` system writes while preserving bare-metal CPU/SSD/GPU throughput (network allowed) |
| `processcontainer` | `--mxc-readonly` / `readOnly: true` | Sandboxed PowerShell (`pwsh.exe` if configured/installed, else Windows PowerShell 5.1) | Strict filesystem allowlist + default-deny network (`allowNetwork` / `allowHostLoopback` opt-in per workspace) |

Pi's built-in file tools (`read`, `write`, `edit`, `grep`, `find`, `ls`) are also canonical-path (`realpath`) checked against workspace boundaries and sensitive paths (`~/.pi`, `~/.ssh`, `~/.aws`, browser profiles, `.env*`, `.git/hooks`, `.git/config`, etc.).

## Requirements

- Windows 11 with MXC support (`isolation_session` / `processcontainer`)
- Git for Windows (`C:\Program Files\Git\bin\bash.exe`) for `isolation_session`
- Any CLI toolchains needed inside `isolation_session` (e.g. Python, Node, Git, MSVC) should be installed machine-wide (e.g. under `C:\Program Files\`) and on Machine `PATH`, since ephemeral users cannot read your personal user profile

## Installation

Clone into your Pi extensions directory and install dependencies:

```powershell
git clone https://github.com/jaydensipe/Pi-MXC-Sandbox.git "$HOME\.pi\agent\extensions\Pi-MXC-Sandbox"
cd "$HOME\.pi\agent\extensions\Pi-MXC-Sandbox"
npm install
```

Pi automatically loads extensions discovered in `~/.pi/agent/extensions/`. Run `/sandbox` inside a Pi session to verify the active backend and policy.

## Usage

- **Status command**: `/sandbox`
- **CLI flags**:
  - `--mxc-backend <isolation_session|processcontainer>`
  - `--mxc-readonly` (enforces read-only via `processcontainer`)
- **Environment variables**: `PI_MXC_BACKEND`, `PI_MXC_READONLY=1`, `PI_MXC_PWSH` (path to `pwsh.exe`), `PI_MXC_SANDBOX=0` (or `false` to disable)

## Configuration

Optional config file at `~/.pi/agent/mxc-sandbox.json`:

```json
{
  "backend": "isolation_session",
  "pwshPath": "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
  "extraReadonlyPaths": [],
  "extraReadwritePaths": [],
  "workspaces": {
    "C:\\Projects\\my-app": {
      "backend": "processcontainer",
      "readOnly": false,
      "allowNetwork": false,
      "allowHostLoopback": false
    }
  }
}
```

- `pwshPath` (or `PI_MXC_PWSH`, or default `C:\Program Files\PowerShell\7\pwsh.exe`) automatically grants its directory read-only access in `processcontainer` mode.
- `allowNetwork` and `allowHostLoopback` apply to `processcontainer`; `isolation_session` currently allows network access.

## Runtime Status File

While active, each Pi process writes a JSON status file at `~/.pi/agent/run/mxc-sandbox-<pid>.json` (atomically updated when an `isolation_session` is provisioned or transitions from `standby` to `active`, and removed on clean shutdown). On startup, stale files from dead PIDs are claimed and any orphaned `IsolationSession` containers recorded in `containerId` are stopped and deprovisioned automatically. If `PI_MXC_PASEO_AGENT_ID` is set by an external host (e.g. Paseo), it is recorded as `agentId` for correlation without being forwarded into sandboxed child shells.

## License

[MIT](LICENSE)

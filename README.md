# mxc-sandbox

Windows 11 MXC (`@microsoft/mxc-sdk`) sandboxing extension for Pi (`@earendil-works/pi-coding-agent`).

## Backends

| Backend | Default for | Shell | Containment |
|---|---|---|---|
| `isolation_session` | Normal read-write sessions | Real Git Bash (`bash`) + sandboxed `powershell` | Ephemeral standard Windows user + isolated session; kernel-blocks `%USERPROFILE%` and `C:\` system writes while preserving bare-metal CPU/SSD/GPU throughput |
| `processcontainer` | `--mxc-readonly` / `readOnly: true` | Sandboxed PowerShell (`pwsh.exe` if configured/installed, else Windows PowerShell 5.1) | Strict filesystem allowlist + default-deny network |

Pi's built-in file tools (`read`, `write`, `edit`, `grep`, `find`, `ls`) are also canonical-path (`realpath`) checked against workspace boundaries and sensitive paths (`~/.pi`, `~/.ssh`, `~/.aws`, browser profiles, `.env*`, `.git/hooks`, `.git/config`, etc.).

## Usage

- **Status command**: `/sandbox`
- **CLI flags**:
  - `--mxc-backend <isolation_session|processcontainer>`
  - `--mxc-readonly` (enforces read-only via `processcontainer`)
- **Environment variables**: `PI_MXC_BACKEND`, `PI_MXC_READONLY=1`, `PI_MXC_PWSH` (path to `pwsh.exe`), `PI_MXC_SANDBOX=0` (or `false` to disable)
- **Optional config**: `~/.pi/agent/mxc-sandbox.json` (global `backend`, `readOnly`, `pwshPath`, `extraReadonlyPaths`, `extraReadwritePaths`, and per-workspace overrides under `workspaces`). When `pwshPath` (or `PI_MXC_PWSH`, or `C:\Program Files\PowerShell\7\pwsh.exe`) points to a portable/installed `pwsh.exe`, its directory is automatically granted read-only access in `processcontainer` mode.

## Runtime Status File

While active, each Pi process writes a JSON status file at `~/.pi/agent/run/mxc-sandbox-<pid>.json` (atomically updated when an `isolation_session` transitions from `standby` to `active`, removed on exit, with dead-PID files pruned at startup). If `PI_MXC_PASEO_AGENT_ID` is set by the host (e.g. Paseo), it is recorded as `agentId` for correlation without being forwarded into sandboxed child shells.

## Requirements

- Windows 11 with MXC support (`isolation_session` / `processcontainer`)
- Git for Windows (`C:\Program Files\Git\bin\bash.exe`) for `isolation_session`
- Any CLI toolchains needed inside `isolation_session` (e.g. Python, Node, Git, MSVC) should be installed machine-wide (e.g. under `C:\Program Files\`) and on Machine `PATH`, since ephemeral users cannot read your personal user profile.

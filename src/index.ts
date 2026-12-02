import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import {
	createBashToolDefinition,
	createPowerShellToolDefinition,
} from "@earendil-works/pi-coding-agent";
import { getPlatformSupport } from "@microsoft/mxc-sdk/v1";
import {
	assertMxcSupported,
	createMxcIsolationBashOperations,
	createMxcIsolationPowerShellOperations,
	createMxcPowerShellOperations,
	IsolationSessionManager,
	retireIsolationSession,
} from "./mxc-shell.ts";
import {
	checkFileToolPath,
	resolveSandboxPolicy,
	type ResolvedSandboxPolicy,
} from "./policy.ts";

const READ_TOOLS = new Set(["read", "grep", "find", "ls"]);
const WRITE_TOOLS = new Set(["write", "edit"]);
const STATUS_RUN_DIR = path.join(os.homedir(), ".pi", "agent", "run");
const STATUS_FILE_RE = /^mxc-sandbox-(\d+)\.json$/;
const RETIRING_FILE_RE = /^mxc-sandbox-(\d+)\.retiring-(\d+)\.json$/;

interface MxcSandboxRuntimeStatus {
	version: 1;
	pid: number;
	agentId: string | null;
	cwd: string;
	workspaceRoot: string;
	backend: ResolvedSandboxPolicy["backend"];
	readOnly: boolean;
	allowNetwork: boolean;
	sessionState: "standby" | "active";
	containerId: string | null;
	agentUserName: string | null;
	startedAt: string;
	updatedAt: string;
}

function isPidAlive(pid: number): boolean {
	if (!Number.isInteger(pid) || pid <= 0) return false;
	try {
		process.kill(pid, 0);
		return true;
	} catch (err) {
		return (err as NodeJS.ErrnoException)?.code === "EPERM";
	}
}

function safeRm(filePath: string): void {
	try {
		fs.rmSync(filePath, { force: true });
	} catch {
		// Best-effort cleanup
	}
}

function claimAndRetireStaleFile(entryPath: string, origPid: number): void {
	const claimedPath = path.join(STATUS_RUN_DIR, `mxc-sandbox-${origPid}.retiring-${process.pid}.json`);
	try {
		fs.renameSync(entryPath, claimedPath);
	} catch {
		// Another process already claimed or removed this file.
		return;
	}

	let containerId: string | null = null;
	try {
		const raw = fs.readFileSync(claimedPath, "utf8");
		const parsed = JSON.parse(raw) as Partial<MxcSandboxRuntimeStatus>;
		if (typeof parsed.containerId === "string" && parsed.containerId.length > 0) {
			containerId = parsed.containerId;
		}
	} catch {
		// Unreadable or corrupt status file — just remove it below.
	}

	if (!containerId) {
		safeRm(claimedPath);
		return;
	}

	void retireIsolationSession(containerId).finally(() => {
		safeRm(claimedPath);
	});
}

function pruneStaleStatusFiles(): void {
	try {
		if (!fs.existsSync(STATUS_RUN_DIR)) return;
		for (const entry of fs.readdirSync(STATUS_RUN_DIR)) {
			const statusMatch = STATUS_FILE_RE.exec(entry);
			if (statusMatch) {
				const pid = Number(statusMatch[1]);
				if (pid !== process.pid && !isPidAlive(pid)) {
					claimAndRetireStaleFile(path.join(STATUS_RUN_DIR, entry), pid);
				}
				continue;
			}

			const retiringMatch = RETIRING_FILE_RE.exec(entry);
			if (retiringMatch) {
				const origPid = Number(retiringMatch[1]);
				const cleanerPid = Number(retiringMatch[2]);
				if (cleanerPid !== process.pid && !isPidAlive(cleanerPid)) {
					claimAndRetireStaleFile(path.join(STATUS_RUN_DIR, entry), origPid);
				}
			}
		}
	} catch {
		// Best-effort cleanup
	}
}

export default function mxcSandboxExtension(pi: ExtensionAPI) {
	if (process.platform !== "win32") {
		return;
	}

	pi.registerFlag("mxc-readonly", {
		description: "Run MXC sandbox in read-only mode (uses ProcessContainer to block all workspace writes)",
		type: "boolean",
		default: false,
	});

	pi.registerFlag("mxc-backend", {
		description: "MXC backend: isolation_session (default, Git Bash) or processcontainer (strict allowlist, PowerShell)",
		type: "string",
	});

	const sandboxTempDir = path.join(os.tmpdir(), `pi-mxc-${process.pid}-${Date.now().toString(36)}`);
	const statusFilePath = path.join(STATUS_RUN_DIR, `mxc-sandbox-${process.pid}.json`);
	const startedAtIso = new Date().toISOString();
	let activeStatusCwd: string | null = null;

	const writeRuntimeStatus = (
		sandbox: ResolvedSandboxPolicy,
		cwd: string,
		options?: { containerId?: string | null; agentUserName?: string | null; active?: boolean },
	) => {
		try {
			fs.mkdirSync(STATUS_RUN_DIR, { recursive: true });
			const resolvedContainerId = options?.containerId ?? isoSession.getContainerId() ?? null;
			const resolvedUser = options?.agentUserName ?? isoSession.getMetadata()?.agentUserName ?? null;
			const isActive = options?.active ?? isoSession.isActive();
			const record: MxcSandboxRuntimeStatus = {
				version: 1,
				pid: process.pid,
				agentId: process.env.PI_MXC_PASEO_AGENT_ID?.trim() || null,
				cwd,
				workspaceRoot: sandbox.workspaceRoot,
				backend: sandbox.backend,
				readOnly: sandbox.readOnly,
				allowNetwork: sandbox.allowNetwork,
				sessionState: sandbox.backend === "isolation_session" ? (isActive ? "active" : "standby") : "active",
				containerId: resolvedContainerId,
				agentUserName: resolvedUser,
				startedAt: startedAtIso,
				updatedAt: new Date().toISOString(),
			};
			const tmpPath = `${statusFilePath}.tmp`;
			fs.writeFileSync(tmpPath, `${JSON.stringify(record, null, 2)}\n`, "utf8");
			fs.renameSync(tmpPath, statusFilePath);
		} catch {
			// Best-effort status reporting
		}
	};

	const removeRuntimeStatus = () => {
		safeRm(statusFilePath);
	};

	const isoSession = new IsolationSessionManager({
		onProvisioned: (containerId, meta) => {
			const cwd = activeStatusCwd ?? process.cwd();
			const sandbox = getPolicy(cwd);
			if (!sandbox.disabled) {
				writeRuntimeStatus(sandbox, cwd, {
					containerId,
					agentUserName: meta.agentUserName,
					active: false,
				});
			}
		},
		onStarted: (containerId, meta) => {
			const cwd = activeStatusCwd ?? process.cwd();
			const sandbox = getPolicy(cwd);
			if (!sandbox.disabled) {
				writeRuntimeStatus(sandbox, cwd, {
					containerId,
					agentUserName: meta.agentUserName,
					active: true,
				});
			}
		},
	});

	// Only drop the status file on synchronous process exit when no container is still live;
	// otherwise keep `containerId` on disk so the next startup's `pruneStaleStatusFiles()`
	// can stop and deprovision the orphaned IsolationSession.
	process.once("exit", () => {
		if (!isoSession.hasPendingContainer()) {
			removeRuntimeStatus();
		}
	});

	let cachedPolicy: ResolvedSandboxPolicy | null = null;
	let cachedCwd: string | null = null;
	let cachedReadOnlyFlag: boolean | null = null;
	let cachedBackendFlag: string | undefined;

	function getPolicy(cwd?: string): ResolvedSandboxPolicy {
		const effectiveCwd = cwd || process.cwd();
		const readOnlyFlag = pi.getFlag("mxc-readonly") === true;
		const rawBackendFlag = pi.getFlag("mxc-backend");
		const backendFlag = typeof rawBackendFlag === "string" && rawBackendFlag.length > 0 ? rawBackendFlag : undefined;

		if (
			cachedPolicy &&
			cachedCwd === effectiveCwd &&
			cachedReadOnlyFlag === readOnlyFlag &&
			cachedBackendFlag === backendFlag
		) {
			return cachedPolicy;
		}
		cachedCwd = effectiveCwd;
		cachedReadOnlyFlag = readOnlyFlag;
		cachedBackendFlag = backendFlag;
		cachedPolicy = resolveSandboxPolicy(effectiveCwd, sandboxTempDir, readOnlyFlag, backendFlag);
		return cachedPolicy;
	}

	const initialPolicy = getPolicy(process.cwd());
	if (initialPolicy.disabled) {
		return;
	}

	// Fail closed at startup if the configured MXC backend isn't supported.
	assertMxcSupported(initialPolicy.backend);
	activeStatusCwd = process.cwd();
	pruneStaleStatusFiles();
	writeRuntimeStatus(initialPolicy, activeStatusCwd);

	// 1. Override built-in `bash` tool:
	//    - isolation_session: runs real Git Bash inside an ephemeral isolated Windows user session.
	//    - processcontainer: disabled fail-closed (Git Bash's msys-2.0.dll fails in BaseContainer).
	const baseBashDef = createBashToolDefinition(process.cwd());
	pi.registerTool({
		...baseBashDef,
		defaultActive: initialPolicy.backend === "isolation_session",
		description:
			initialPolicy.backend === "isolation_session"
				? baseBashDef.description
				: "Disabled inside Windows MXC ProcessContainer. Use the powershell tool instead.",
		promptGuidelines:
			initialPolicy.backend === "isolation_session"
				? [
						...(baseBashDef.promptGuidelines ?? []),
						"Commands run inside a Windows MXC IsolationSession (ephemeral Windows user; C:\\Users\\<host> and C:\\ system files are protected).",
					]
				: undefined,
		async execute(toolCallId, params, signal, onUpdate, ctx) {
			const effectiveCwd = ctx?.cwd ?? process.cwd();
			const sandbox = getPolicy(effectiveCwd);
			if (sandbox.backend !== "isolation_session") {
				throw new Error(
					"MXC sandbox: the bash tool is disabled in ProcessContainer mode because MSYS2/Git Bash cannot run inside Windows BaseContainer. Use the powershell tool instead.",
				);
			}
			const ops = createMxcIsolationBashOperations(isoSession, () => getPolicy(effectiveCwd));
			const tool = createBashToolDefinition(effectiveCwd, { operations: ops });
			return tool.execute(toolCallId, params, signal, onUpdate, ctx);
		},
	});

	// 2. Override built-in `powershell` tool so it NEVER runs unsandboxed in either backend.
	const basePowerShellDef = createPowerShellToolDefinition(process.cwd());
	const initialPowerShellGuideline = initialPolicy.powershellIsCore
		? "Commands run inside a Windows MXC sandbox. Shell is PowerShell 7 (pwsh; supports && and ||)."
		: "Commands run inside a Windows MXC sandbox. Shell is Windows PowerShell 5.1 (no && operator; chain with ; or check $LASTEXITCODE).";
	pi.registerTool({
		...basePowerShellDef,
		defaultActive: initialPolicy.backend === "processcontainer",
		promptGuidelines: [
			...(basePowerShellDef.promptGuidelines ?? []),
			initialPowerShellGuideline,
		],
		async execute(toolCallId, params, signal, onUpdate, ctx) {
			const effectiveCwd = ctx?.cwd ?? process.cwd();
			const sandbox = getPolicy(effectiveCwd);
			const ops =
				sandbox.backend === "isolation_session"
					? createMxcIsolationPowerShellOperations(isoSession, () => getPolicy(effectiveCwd))
					: createMxcPowerShellOperations(() => getPolicy(effectiveCwd));
			const tool = createPowerShellToolDefinition(effectiveCwd, { operations: ops });
			return tool.execute(toolCallId, params, signal, onUpdate, ctx);
		},
	});

	// 3. Configure active shell tools on session start and show footer status.
	pi.on("session_start", async (_event, ctx) => {
		const sandbox = getPolicy(ctx.cwd);
		if (sandbox.disabled) {
			removeRuntimeStatus();
			return;
		}

		assertMxcSupported(sandbox.backend);
		fs.mkdirSync(sandbox.sandboxTempDir, { recursive: true });
		activeStatusCwd = ctx.cwd;
		writeRuntimeStatus(sandbox, ctx.cwd);

		const active = pi.getActiveTools();
		let next = [...active];

		if (sandbox.backend === "processcontainer") {
			if (next.includes("bash")) {
				next = next.filter((name) => name !== "bash");
				if (!next.includes("powershell")) {
					next.push("powershell");
				}
			}
		} else {
			// isolation_session: prefer native Git Bash when powershell was swapped in
			if (next.includes("powershell") && !next.includes("bash")) {
				next = next.filter((name) => name !== "powershell");
				next.push("bash");
			}
		}

		if (sandbox.readOnly) {
			next = next.filter((name) => !WRITE_TOOLS.has(name));
		}
		if (next.length !== active.length || next.some((t, i) => t !== active[i])) {
			pi.setActiveTools(next);
		}

		if (ctx.hasUI) {
			const label =
				sandbox.backend === "isolation_session"
					? "MXC:ISO"
					: sandbox.readOnly
						? "MXC:RO"
						: "MXC:RW";
			ctx.ui.setStatus("mxc-sandbox", ctx.ui.theme.fg("accent", label));
		}
	});

	// 4. Enforce canonical realpath containment on all built-in file tools (`read`, `write`, `edit`, `grep`, `find`, `ls`).
	pi.on("tool_call", async (event, ctx) => {
		const sandbox = getPolicy(ctx.cwd);
		if (sandbox.disabled) return undefined;

		const isRead = READ_TOOLS.has(event.toolName);
		const isWrite = WRITE_TOOLS.has(event.toolName);
		if (!isRead && !isWrite) {
			return undefined;
		}

		const rawPath =
			typeof event.input === "object" && event.input !== null && "path" in event.input
				? (event.input as { path?: unknown }).path
				: undefined;
		const pathStr = typeof rawPath === "string" ? rawPath : undefined;

		const check = checkFileToolPath(pathStr, ctx.cwd, isWrite ? "write" : "read", sandbox);
		if (!check.allowed) {
			return { block: true, reason: check.reason };
		}
		return undefined;
	});

	// 5. Route interactive `!` shell commands through the active MXC backend.
	pi.on("user_bash", async (_event, ctx) => {
		const sandbox = getPolicy(ctx.cwd);
		if (sandbox.disabled) return undefined;
		if (sandbox.backend === "isolation_session") {
			return { operations: createMxcIsolationBashOperations(isoSession, () => getPolicy(ctx.cwd)) };
		}
		return { operations: createMxcPowerShellOperations(() => getPolicy(ctx.cwd)) };
	});

	// 6. Inform the model cleanly about the active MXC Windows sandbox environment.
	pi.on("before_agent_start", async (event, ctx) => {
		const sandbox = getPolicy(ctx.cwd);
		if (sandbox.disabled) return undefined;

		let note: string;
		if (sandbox.backend === "isolation_session") {
			note =
				`\n\n[MXC IsolationSession active: bash runs under an ephemeral isolated Windows user (C:\\Users\\<host> and C:\\ system files are protected; file tools are restricted to workspace). ` +
				`Workspace root: ${sandbox.workspaceRoot}]`;
		} else {
			const modeLabel = sandbox.readOnly ? "read-only" : "read-write inside workspace only";
			const netLabel = sandbox.allowNetwork ? "network allowed" : "network egress denied";
			const shellLabel = sandbox.powershellIsCore
				? "PowerShell 7 (`pwsh` — supports `&&` and `||`)"
				: "Windows PowerShell 5.1 — chain commands with `;` instead of `&&`";
			note =
				`\n\n[MXC ProcessContainer active: ${modeLabel}; ${netLabel}; ` +
				`use the \`powershell\` tool (${shellLabel}). ` +
				`Workspace root: ${sandbox.workspaceRoot}]`;
		}

		return {
			systemPrompt: `${event.systemPrompt}${note}`,
		};
	});

	// 7. Clean up IsolationSession + status file + temp dir on shutdown.
	pi.on("session_shutdown", async (_event, ctx) => {
		if (ctx.hasUI) {
			ctx.ui.setStatus("mxc-sandbox", undefined);
		}
		await isoSession.dispose();
		removeRuntimeStatus();
		try {
			fs.rmSync(sandboxTempDir, { recursive: true, force: true });
		} catch {
			// Best-effort cleanup
		}
	});

	// 8. Register `/sandbox` status command for inspection.
	pi.registerCommand("sandbox", {
		description: "Show MXC Windows sandbox status and active policy",
		handler: async (_args, ctx: ExtensionContext) => {
			const sandbox = getPolicy(ctx.cwd);
			const support = getPlatformSupport();
			const isoMeta = isoSession.getMetadata();
			const lines = [
				`MXC Sandbox: ${sandbox.disabled ? "DISABLED" : "ACTIVE"} | Backend: ${sandbox.backend}`,
				sandbox.backend === "isolation_session"
					? `IsolationSession: ${isoMeta ? `active (user=${isoMeta.agentUserName})` : "standby (starts on first shell command)"}`
					: `Tier: ${support.isolationTier ?? "processcontainer"} | Network egress: ${sandbox.allowNetwork ? "allow" : "deny"} | Host loopback: ${sandbox.allowHostLoopback ? "allow" : "deny"}`,
				`Mode: ${sandbox.readOnly ? "read-only" : "read-write (workspace)"}`,
				`PowerShell: ${sandbox.powershellExe} (${sandbox.powershellIsCore ? "PowerShell 7" : "Windows PowerShell 5.1"})`,
				`Workspace: ${sandbox.workspaceRoot}`,
				`Read/write roots (file tools): ${sandbox.readwriteRoots.join(", ")}`,
				`Denied paths (${sandbox.deniedPaths.length}): ${sandbox.deniedPaths.slice(0, 6).join(", ")}${sandbox.deniedPaths.length > 6 ? ", ..." : ""}`,
				`Active tools: ${pi.getActiveTools().join(", ")}`,
			];
			ctx.ui.notify(lines.join("\n"), "info");
		},
	});
}

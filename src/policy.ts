import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { policy } from "@microsoft/mxc-sdk/v1";

export type MxcBackend = "isolation_session" | "processcontainer";

export interface SandboxUserConfig {
	/** Disable MXC sandboxing completely (default: false). */
	disabled?: boolean;
	/** MXC backend: "isolation_session" (default, real Git Bash + C:\ protection) or "processcontainer" (strict allowlist + no network, PowerShell). */
	backend?: MxcBackend;
	/** Global read-only mode (default: false; forces processcontainer for kernel read-only enforcement). */
	readOnly?: boolean;
	/** Optional path to PowerShell 7 (`pwsh.exe`). Auto-detects `C:\Program Files\PowerShell\7\pwsh.exe` if unset, falling back to Windows PowerShell 5.1. */
	pwshPath?: string;
	/** Additional paths readable by both Pi file tools and MXC shell commands. */
	extraReadonlyPaths?: string[];
	/** Additional paths readable and writable by both Pi file tools and MXC shell commands. */
	extraReadwritePaths?: string[];
	/** Per-workspace overrides keyed by absolute path prefix (case-insensitive on Windows). */
	workspaces?: Record<
		string,
		{
			backend?: MxcBackend;
			readOnly?: boolean;
			allowNetwork?: boolean;
			allowHostLoopback?: boolean;
			extraReadonlyPaths?: string[];
			extraReadwritePaths?: string[];
		}
	>;
}

export interface ResolvedSandboxPolicy {
	disabled: boolean;
	backend: MxcBackend;
	readOnly: boolean;
	allowNetwork: boolean;
	allowHostLoopback: boolean;
	workspaceRoot: string;
	sandboxTempDir: string;
	/** Resolved PowerShell executable (`pwsh.exe` if configured/installed, else Windows PowerShell 5.1). */
	powershellExe: string;
	/** True when `powershellExe` is PowerShell 7+ (`pwsh.exe`). */
	powershellIsCore: boolean;
	/** Canonical paths Pi's write/edit tools and MXC shell may read+write. */
	readwriteRoots: string[];
	/** Canonical paths Pi's read/grep/find/ls tools may read (superset includes readwriteRoots). */
	fileToolReadRoots: string[];
	/** Canonical paths MXC shell may read-only (toolchains, SDKs, etc.). */
	mxcReadonlyPaths: string[];
	/** Canonical paths explicitly denied for both Pi file tools and MXC shell. */
	deniedPaths: string[];
}

const SENSITIVE_HOME_RELATIVES = [
	".pi",
	".ssh",
	".aws",
	".gnupg",
	".kube",
	".azure",
	".docker",
	".gemini",
	".git-credentials",
	".netrc",
	".npmrc",
	path.join(".config", "gh"),
	path.join("AppData", "Local", "Google", "Chrome", "User Data"),
	path.join("AppData", "Local", "Microsoft", "Edge", "User Data"),
	path.join("AppData", "Local", "BraveSoftware", "Brave-Browser", "User Data"),
	path.join("AppData", "Roaming", "Mozilla", "Firefox"),
];

const WINDOWS_TOOLCHAIN_RO_CANDIDATES = [
	"C:\\Program Files\\Git",
	"C:\\Program Files\\Microsoft Visual Studio",
	"C:\\Program Files (x86)\\Microsoft Visual Studio",
	"C:\\Program Files (x86)\\Windows Kits",
	"C:\\ProgramData\\Microsoft\\VisualStudio",
	"C:\\VulkanSDK",
];

const SAFE_ENV_FILENAMES = new Set([".env.example", ".env.sample", ".env.template", ".env.dist"]);
const PI_TRUNCATED_LOG_RE = /^pi-(?:bash|powershell)-[a-zA-Z0-9._-]+\.log$/;

export function normalizeWinKey(p: string): string {
	const resolved = path.resolve(p).replace(/[\\/]+$/, "");
	// Keep drive root trailing backslash (e.g. "c:\\")
	const canonical = /^[a-zA-Z]:$/.test(resolved) ? `${resolved}\\` : resolved;
	return process.platform === "win32" ? canonical.toLowerCase() : canonical;
}

/**
 * Resolve symlinks/junctions even when the target path does not yet exist by
 * resolving the deepest existing ancestor and re-appending the remaining segments.
 */
export function resolveRealPath(targetPath: string): string {
	const abs = path.resolve(targetPath);
	try {
		return fs.realpathSync.native(abs);
	} catch {
		const missing: string[] = [];
		let cur = abs;
		while (true) {
			const parent = path.dirname(cur);
			if (parent === cur) {
				return abs;
			}
			missing.unshift(path.basename(cur));
			cur = parent;
			try {
				const realBase = fs.realpathSync.native(cur);
				return path.join(realBase, ...missing);
			} catch {
				// Keep walking up
			}
		}
	}
}

export function isPathInside(root: string, candidate: string): boolean {
	const r = normalizeWinKey(root);
	const c = normalizeWinKey(candidate);
	if (c === r) return true;
	const prefix = r.endsWith(path.sep) ? r : `${r}${path.sep}`;
	return c.startsWith(prefix);
}

export function dedupePaths(paths: string[]): string[] {
	const seen = new Set<string>();
	const out: string[] = [];
	for (const p of paths) {
		if (!p) continue;
		const resolved = path.resolve(p);
		const key = normalizeWinKey(resolved);
		if (!seen.has(key)) {
			seen.add(key);
			out.push(resolved);
		}
	}
	return out;
}

export function loadUserConfig(): SandboxUserConfig {
	const configPath = path.join(os.homedir(), ".pi", "agent", "mxc-sandbox.json");
	try {
		if (!fs.existsSync(configPath)) return {};
		const raw = fs.readFileSync(configPath, "utf8");
		const parsed = JSON.parse(raw);
		return typeof parsed === "object" && parsed !== null ? (parsed as SandboxUserConfig) : {};
	} catch {
		return {};
	}
}

function buildDeniedPaths(workspaceRoot: string): string[] {
	const home = os.homedir();
	const denied: string[] = [];

	for (const rel of SENSITIVE_HOME_RELATIVES) {
		const full = path.join(home, rel);
		if (fs.existsSync(full)) {
			const real = resolveRealPath(full);
			// Never deny an ancestor of the active workspace (e.g. if user explicitly opened a subdir)
			if (!isPathInside(real, workspaceRoot)) {
				denied.push(real);
			}
		}
	}

	// Handle ~/.paseo specially: if workspace is inside ~/.paseo/local-plugins,
	// only deny ~/.paseo/config.json (which may hold provider keys) and ~/.paseo/daemon.
	const paseoDir = path.join(home, ".paseo");
	if (fs.existsSync(paseoDir)) {
		const realPaseo = resolveRealPath(paseoDir);
		if (isPathInside(realPaseo, workspaceRoot)) {
			for (const sensitive of ["config.json", "daemon", "auth.json"]) {
				const p = path.join(realPaseo, sensitive);
				if (fs.existsSync(p)) denied.push(resolveRealPath(p));
			}
		} else {
			denied.push(realPaseo);
		}
	}

	return dedupePaths(denied);
}

function discoverMxcToolchainReadonlyPaths(deniedPaths: string[]): string[] {
	const discovered: string[] = [];

	try {
		const tools = policy.filesystem.getAvailableToolsPolicy(process.env, {
			containerType: "processcontainer",
		});
		discovered.push(...tools.readonlyPaths);
	} catch {
		// Best-effort discovery
	}

	try {
		const userProf = policy.filesystem.getUserProfilePolicy(process.env);
		discovered.push(...userProf.readonlyPaths);
	} catch {
		// Best-effort discovery
	}

	for (const candidate of WINDOWS_TOOLCHAIN_RO_CANDIDATES) {
		if (fs.existsSync(candidate)) discovered.push(candidate);
	}

	const appData = process.env.APPDATA;
	if (appData) {
		for (const sub of ["Python", "npm"]) {
			const p = path.join(appData, sub);
			if (fs.existsSync(p)) discovered.push(p);
		}
	}

	// Filter out any path that falls inside a denied sensitive tree (e.g. ~/.pi/agent/bin or ~/.gemini/...)
	const safe = discovered.filter((p) => {
		const real = resolveRealPath(p);
		return !deniedPaths.some((denied) => isPathInside(denied, real) || isPathInside(real, denied));
	});

	return dedupePaths(safe);
}

function parseBackend(value: unknown): MxcBackend | undefined {
	if (value === "isolation_session" || value === "processcontainer") return value;
	return undefined;
}

function resolvePowerShellExe(configuredPath?: string): { exe: string; isCore: boolean } {
	const candidates = [
		process.env.PI_MXC_PWSH?.trim(),
		configuredPath?.trim(),
		"C:\\Program Files\\PowerShell\\7\\pwsh.exe",
		"C:\\Program Files\\PowerShell\\7-preview\\pwsh.exe",
	];
	for (const candidate of candidates) {
		if (!candidate) continue;
		try {
			if (fs.existsSync(candidate)) {
				const real = resolveRealPath(candidate);
				return {
					exe: real,
					isCore: path.basename(real).toLowerCase() === "pwsh.exe",
				};
			}
		} catch {
			// Ignore unreadable candidates and keep falling back
		}
	}
	const systemRoot = process.env.SystemRoot || "C:\\Windows";
	return {
		exe: path.join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
		isCore: false,
	};
}

export function resolveSandboxPolicy(
	cwd: string,
	sandboxTempDir: string,
	readOnlyFlag = false,
	backendFlag?: string,
): ResolvedSandboxPolicy {
	const workspaceRoot = resolveRealPath(cwd);
	const realTemp = resolveRealPath(sandboxTempDir);
	const config = loadUserConfig();

	let wsOverride: NonNullable<SandboxUserConfig["workspaces"]>[string] | undefined;
	if (config.workspaces) {
		let bestLen = -1;
		for (const [key, value] of Object.entries(config.workspaces)) {
			const realKey = resolveRealPath(key);
			if (isPathInside(realKey, workspaceRoot) && realKey.length > bestLen) {
				bestLen = realKey.length;
				wsOverride = value;
			}
		}
	}

	const envDisabled = process.env.PI_MXC_SANDBOX === "0" || process.env.PI_MXC_SANDBOX === "false";
	const envReadOnly = process.env.PI_MXC_READONLY === "1" || process.env.PI_MXC_READONLY === "true";
	const envBackend = parseBackend(process.env.PI_MXC_BACKEND);

	const disabled = Boolean(config.disabled || envDisabled);
	const readOnly = Boolean(readOnlyFlag || envReadOnly || wsOverride?.readOnly || config.readOnly);

	// Default to isolation_session (real Git Bash + C:\ kernel isolation),
	// except read-only mode forces processcontainer unless explicitly overridden by CLI/env.
	const explicitBackend =
		parseBackend(backendFlag) ?? envBackend ?? parseBackend(wsOverride?.backend) ?? parseBackend(config.backend);
	const backend: MxcBackend = readOnly
		? (parseBackend(backendFlag) ?? envBackend ?? "processcontainer")
		: (explicitBackend ?? "isolation_session");

	// isolation_session currently provisions with network allowed; allowNetwork / allowHostLoopback
	// workspace overrides restrict processcontainer egress and host-loopback access.
	const allowNetwork = backend === "isolation_session" ? true : Boolean(wsOverride?.allowNetwork);
	const allowHostLoopback = backend === "isolation_session" ? true : Boolean(wsOverride?.allowHostLoopback);

	const extraRw = [
		...(config.extraReadwritePaths ?? []),
		...(wsOverride?.extraReadwritePaths ?? []),
	]
		.filter((p) => p && fs.existsSync(p))
		.map(resolveRealPath);

	const extraRo = [
		...(config.extraReadonlyPaths ?? []),
		...(wsOverride?.extraReadonlyPaths ?? []),
	]
		.filter((p) => p && fs.existsSync(p))
		.map(resolveRealPath);

	const deniedPaths = buildDeniedPaths(workspaceRoot);
	const powershell = resolvePowerShellExe(config.pwshPath);
	const powershellDir = path.dirname(powershell.exe);
	const powershellRoPaths =
		powershell.isCore &&
		!deniedPaths.some((denied) => isPathInside(denied, powershellDir) || isPathInside(powershellDir, denied))
			? [powershellDir]
			: [];
	const readwriteRoots = readOnly
		? dedupePaths([realTemp])
		: dedupePaths([workspaceRoot, realTemp, ...extraRw]);
	const fileToolReadRoots = dedupePaths([workspaceRoot, realTemp, ...extraRw, ...extraRo]);
	const mxcReadonlyPaths =
		backend === "processcontainer"
			? dedupePaths([
					...(readOnly ? [workspaceRoot] : []),
					...extraRo,
					...powershellRoPaths,
					...discoverMxcToolchainReadonlyPaths(deniedPaths),
				])
			: dedupePaths([...(readOnly ? [workspaceRoot] : []), ...extraRo]);

	return {
		disabled,
		backend,
		readOnly,
		allowNetwork,
		allowHostLoopback,
		workspaceRoot,
		sandboxTempDir: realTemp,
		powershellExe: powershell.exe,
		powershellIsCore: powershell.isCore,
		readwriteRoots,
		fileToolReadRoots,
		mxcReadonlyPaths,
		deniedPaths,
	};
}

export function stripAtPrefix(rawPath: string): string {
	return rawPath.startsWith("@") ? rawPath.slice(1) : rawPath;
}

export function checkFileToolPath(
	rawPath: string | undefined,
	cwd: string,
	mode: "read" | "write",
	sandbox: ResolvedSandboxPolicy,
): { allowed: true; realPath: string } | { allowed: false; reason: string } {
	const cleaned = stripAtPrefix((rawPath ?? ".").trim() || ".");
	const resolved = path.isAbsolute(cleaned) ? cleaned : path.resolve(cwd, cleaned);
	const real = resolveRealPath(resolved);

	// 1. Block denied sensitive paths unconditionally
	for (const denied of sandbox.deniedPaths) {
		if (isPathInside(denied, real)) {
			return { allowed: false, reason: `MXC sandbox: access to sensitive path "${real}" is denied.` };
		}
	}

	// 2. Block .env secret files (allow templates like .env.example)
	const base = path.basename(real).toLowerCase();
	if ((base === ".env" || base.startsWith(".env.")) && !SAFE_ENV_FILENAMES.has(base)) {
		return { allowed: false, reason: `MXC sandbox: access to environment secret file "${base}" is denied.` };
	}

	// 3. Block writes to .git/hooks or .git/config
	if (mode === "write") {
		const norm = real.replace(/\\/g, "/").toLowerCase();
		if (norm.includes("/.git/hooks/") || norm.endsWith("/.git/hooks") || norm.endsWith("/.git/config")) {
			return { allowed: false, reason: `MXC sandbox: writing to git hook/config "${real}" is denied.` };
		}
	}

	// 4. Allow reading Pi's own truncated shell output logs in os.tmpdir()
	if (mode === "read") {
		const realOsTmp = resolveRealPath(os.tmpdir());
		if (
			normalizeWinKey(path.dirname(real)) === normalizeWinKey(realOsTmp) &&
			PI_TRUNCATED_LOG_RE.test(path.basename(real))
		) {
			return { allowed: true, realPath: real };
		}
	}

	// 5. Enforce allowed roots
	const roots = mode === "write" ? sandbox.readwriteRoots : sandbox.fileToolReadRoots;
	const inside = roots.some((root) => isPathInside(root, real));
	if (!inside) {
		if (mode === "write" && sandbox.readOnly) {
			return { allowed: false, reason: `MXC sandbox: session is read-only; cannot write "${real}".` };
		}
		return {
			allowed: false,
			reason: `MXC sandbox: ${mode} outside workspace is denied ("${real}" is outside "${sandbox.workspaceRoot}").`,
		};
	}

	return { allowed: true, realPath: real };
}

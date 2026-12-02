import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { BashOperations } from "@earendil-works/pi-coding-agent";
import {
	deprovisionContainer,
	getPlatformSupport,
	provisionContainer,
	spawn,
	spawnInContainer,
	startContainer,
	stopContainer,
	type ContainerId,
	type ContainerRequest,
	type IsolationSessionProvisionMetadata,
} from "@microsoft/mxc-sdk/v1";
import { checkFileToolPath, type MxcBackend, type ResolvedSandboxPolicy } from "./policy.ts";

const UTF8_OUTPUT_PREFIX =
	"$ProgressPreference = 'SilentlyContinue'; try { [Console]::OutputEncoding=[System.Text.Encoding]::UTF8 } catch {}\n";
const WINDOWS_POWERSHELL_EXIT_SUFFIX =
	'\n;\nif ($?) { exit 0 }\nif (($LASTEXITCODE -eq 0) -and ("$($Error[0].FullyQualifiedErrorId)" -like "NativeCommandError*")) { exit 0 }\nexit 1';

const SECRET_ENV_PATTERNS = [
	/_API_KEY$/i,
	/_SECRET$/i,
	/_TOKEN$/i,
	/^ANTHROPIC_/i,
	/^OPENAI_/i,
	/^OPENROUTER_/i,
	/^GEMINI_/i,
	/^GOOGLE_API_KEY$/i,
	/^AWS_/i,
	/^AZURE_/i,
	/^GH_TOKEN$/i,
	/^GITHUB_TOKEN$/i,
];

function isSecretEnvKey(key: string): boolean {
	return SECRET_ENV_PATTERNS.some((re) => re.test(key));
}

export function findGitBashExe(): string | null {
	const candidates = [
		"C:\\Program Files\\Git\\bin\\bash.exe",
		"C:\\Program Files (x86)\\Git\\bin\\bash.exe",
	];
	for (const candidate of candidates) {
		if (fs.existsSync(candidate)) return candidate;
	}
	return null;
}

function buildEncodedPowerShellCommand(
	script: string,
	powershellExe: string,
	useCallPrefix = false,
): string {
	const suffix = script.endsWith("`") ? "" : WINDOWS_POWERSHELL_EXIT_SUFFIX;
	const fullScript = `${UTF8_OUTPUT_PREFIX}${script}${suffix}`;
	const encoded = Buffer.from(fullScript, "utf16le").toString("base64");
	const prefix = useCallPrefix ? "call " : "";
	return `${prefix}"${powershellExe}" -NoLogo -NoProfile -NonInteractive -InputFormat None -OutputFormat Text -ExecutionPolicy Bypass -EncodedCommand ${encoded}`;
}

function forwardSafePiEnv(env: Record<string, string>, callerEnv?: NodeJS.ProcessEnv): void {
	if (!callerEnv) return;
	for (const [key, value] of Object.entries(callerEnv)) {
		if (typeof value !== "string") continue;
		if (key === "PI_MXC_PASEO_AGENT_ID") continue;
		if (key.startsWith("PI_") && !isSecretEnvKey(key)) {
			env[key] = value;
		}
	}
}

function buildProcessContainerEnvironment(
	sandbox: ResolvedSandboxPolicy,
	callerEnv?: NodeJS.ProcessEnv,
): Record<string, string> {
	const env: Record<string, string> = {
		TEMP: sandbox.sandboxTempDir,
		TMP: sandbox.sandboxTempDir,
		HOME: sandbox.sandboxTempDir,
		USERPROFILE: sandbox.sandboxTempDir,
		LOCALAPPDATA: path.join(sandbox.sandboxTempDir, "AppData", "Local"),
		APPDATA: path.join(sandbox.sandboxTempDir, "AppData", "Roaming"),
		GIT_CONFIG_GLOBAL: path.join(sandbox.sandboxTempDir, "gitconfig"),
		GIT_CONFIG_COUNT: "1",
		GIT_CONFIG_KEY_0: "safe.directory",
		GIT_CONFIG_VALUE_0: "*",
		PYTHONUTF8: "1",
		POWERSHELL_UPDATECHECK: "Off",
		POWERSHELL_TELEMETRY_OPTOUT: "1",
	};
	forwardSafePiEnv(env, callerEnv);
	return env;
}

function buildIsolationSessionEnvironment(callerEnv?: NodeJS.ProcessEnv): Record<string, string> {
	const env: Record<string, string> = {
		GIT_CONFIG_COUNT: "1",
		GIT_CONFIG_KEY_0: "safe.directory",
		GIT_CONFIG_VALUE_0: "*",
		PYTHONUTF8: "1",
		POWERSHELL_UPDATECHECK: "Off",
		POWERSHELL_TELEMETRY_OPTOUT: "1",
	};
	forwardSafePiEnv(env, callerEnv);
	return env;
}

export function assertMxcSupported(backend: MxcBackend): void {
	const support = getPlatformSupport();
	if (!support.isSupported || !support.availableMethods.includes(backend)) {
		throw new Error(
			`MXC backend "${backend}" is not supported on this host (${support.reason || "unavailable"}). Refusing unsandboxed execution.`,
		);
	}
	if (backend === "isolation_session" && !findGitBashExe()) {
		throw new Error(
			"MXC isolation_session requires Git Bash (C:\\Program Files\\Git\\bin\\bash.exe). Refusing unsandboxed execution.",
		);
	}
}

export async function retireIsolationSession(containerId: string): Promise<void> {
	const id = containerId as ContainerId<"isolation_session">;
	try {
		await stopContainer(id);
	} catch {
		// Best-effort stop (container may already be stopped or only provisioned)
	}
	try {
		await deprovisionContainer(id);
	} catch {
		// Best-effort deprovision
	}
}

export class IsolationSessionManager {
	private containerId: ContainerId<"isolation_session"> | null = null;
	private retiringContainerId: ContainerId<"isolation_session"> | null = null;
	private metadata: IsolationSessionProvisionMetadata | null = null;
	private started = false;
	private initPromise: Promise<{
		containerId: ContainerId<"isolation_session">;
		metadata: IsolationSessionProvisionMetadata;
	}> | null = null;
	private disposing = false;
	private readonly onProvisioned?: (
		containerId: ContainerId<"isolation_session">,
		metadata: IsolationSessionProvisionMetadata,
	) => void;
	private readonly onStarted?: (
		containerId: ContainerId<"isolation_session">,
		metadata: IsolationSessionProvisionMetadata,
	) => void;

	constructor(options?: {
		onProvisioned?: (
			containerId: ContainerId<"isolation_session">,
			metadata: IsolationSessionProvisionMetadata,
		) => void;
		onStarted?: (
			containerId: ContainerId<"isolation_session">,
			metadata: IsolationSessionProvisionMetadata,
		) => void;
	}) {
		this.onProvisioned = options?.onProvisioned;
		this.onStarted = options?.onStarted;
	}

	getContainerId(): ContainerId<"isolation_session"> | null {
		return this.containerId;
	}

	hasPendingContainer(): boolean {
		return this.containerId !== null || this.retiringContainerId !== null;
	}

	getMetadata(): IsolationSessionProvisionMetadata | null {
		return this.metadata;
	}

	isActive(): boolean {
		return this.containerId !== null && this.started;
	}

	async ensureStarted(): Promise<{
		containerId: ContainerId<"isolation_session">;
		metadata: IsolationSessionProvisionMetadata;
	}> {
		if (this.disposing) {
			throw new Error("MXC IsolationSession is shutting down.");
		}
		if (this.containerId && this.started && this.metadata) {
			return { containerId: this.containerId, metadata: this.metadata };
		}
		if (this.initPromise) {
			return this.initPromise;
		}

		this.initPromise = (async () => {
			assertMxcSupported("isolation_session");
			const prov = await provisionContainer({
				containment: "isolation_session",
				network: {
					egress: { default: "allow" },
					ingress: { default: "allow", hostLoopback: "allow" },
				},
				appId: "pi-mxc-sandbox",
			});
			this.containerId = prov.containerId;
			if (!prov.metadata) {
				await this.dispose(false);
				throw new Error("MXC IsolationSession did not return provision metadata.");
			}
			this.metadata = prov.metadata;

			try {
				this.onProvisioned?.(prov.containerId, prov.metadata);
			} catch {
				// Best-effort status callback
			}

			try {
				await startContainer(prov.containerId);
				this.started = true;
			} catch (err) {
				await this.dispose(false);
				throw err;
			}

			try {
				this.onStarted?.(prov.containerId, prov.metadata);
			} catch {
				// Best-effort status callback
			}

			return { containerId: prov.containerId, metadata: prov.metadata };
		})();

		try {
			return await this.initPromise;
		} catch (err) {
			this.initPromise = null;
			throw err;
		}
	}

	async dispose(permanent = true): Promise<void> {
		if (permanent) {
			this.disposing = true;
		}
		const id = this.containerId;
		const wasStarted = this.started;
		this.containerId = null;
		this.started = false;
		this.metadata = null;
		this.initPromise = null;

		if (!id) return;
		this.retiringContainerId = id;
		try {
			if (wasStarted) {
				try {
					await stopContainer(id);
				} catch {
					// Best-effort stop
				}
			}
			try {
				await deprovisionContainer(id);
			} catch {
				// Best-effort deprovision
			}
		} finally {
			if (this.retiringContainerId === id) {
				this.retiringContainerId = null;
			}
		}
	}
}

async function runStreamingProcess(
	proc: Awaited<ReturnType<typeof spawn>>,
	onData: (chunk: Buffer) => void,
	signal: AbortSignal | undefined,
	timeout: number | undefined,
	timeoutMs: number | undefined,
): Promise<{ exitCode: number | null }> {
	const onAbort = () => {
		try {
			proc.kill();
		} catch {
			// Already exited
		}
	};

	if (signal) {
		if (signal.aborted) {
			onAbort();
		} else {
			signal.addEventListener("abort", onAbort, { once: true });
		}
	}

	try {
		const emit = (chunk: Buffer | string) => {
			onData(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
		};
		proc.standardOutput?.on("data", emit);
		proc.standardError?.on("data", emit);

		const result = await proc.wait();

		if (signal?.aborted) {
			throw new Error("aborted");
		}
		if (result.timedOut) {
			throw new Error(`timeout:${timeout ?? Math.round((timeoutMs ?? 0) / 1000)}`);
		}
		return { exitCode: result.exitCode };
	} finally {
		signal?.removeEventListener("abort", onAbort);
		try {
			proc.dispose();
		} catch {
			// Ignore disposal errors
		}
	}
}

function validateCwd(cwd: string, sandbox: ResolvedSandboxPolicy): string {
	const cwdCheck = checkFileToolPath(cwd, sandbox.workspaceRoot, "read", sandbox);
	if (!cwdCheck.allowed) {
		throw new Error(cwdCheck.reason);
	}
	if (!fs.existsSync(cwdCheck.realPath)) {
		throw new Error(`Working directory does not exist: ${cwdCheck.realPath}`);
	}
	return cwdCheck.realPath;
}

function computeTimeoutMs(timeout: number | undefined): number | undefined {
	return typeof timeout === "number" && Number.isFinite(timeout) && timeout > 0
		? Math.min(Math.round(timeout * 1000), 2_147_483_647)
		: undefined;
}

export function createMxcPowerShellOperations(
	getPolicy: () => ResolvedSandboxPolicy,
): BashOperations {
	return {
		exec: async (command, cwd, { onData, signal, timeout, env }) => {
			if (signal?.aborted) {
				throw new Error("aborted");
			}

			assertMxcSupported("processcontainer");

			const sandbox = getPolicy();
			const realCwd = validateCwd(cwd, sandbox);
			fs.mkdirSync(path.join(sandbox.sandboxTempDir, "AppData", "Local"), { recursive: true });
			fs.mkdirSync(path.join(sandbox.sandboxTempDir, "AppData", "Roaming"), { recursive: true });
			const timeoutMs = computeTimeoutMs(timeout);

			const request: ContainerRequest = {
				containment: { type: "process" },
				command: buildEncodedPowerShellCommand(command, sandbox.powershellExe, false),
				workingDirectory: realCwd,
				filesystem: {
					readwritePaths: sandbox.readwriteRoots,
					readonlyPaths: sandbox.mxcReadonlyPaths,
					deniedPaths: sandbox.deniedPaths,
				},
				network: {
					egress: { default: sandbox.allowNetwork ? "allow" : "deny" },
					ingress: {
						default: "deny",
						hostLoopback: sandbox.allowHostLoopback ? "allow" : "deny",
					},
				},
				ui: {
					disable: false,
					clipboard: "none",
					allowInputInjection: false,
				},
				inheritDefaultEnvironment: true,
				environment: buildProcessContainerEnvironment(sandbox, env),
				...(timeoutMs !== undefined ? { timeoutMs } : {}),
			};

			const proc = await spawn(request);
			return runStreamingProcess(proc, onData, signal, timeout, timeoutMs);
		},
	};
}

export function createMxcIsolationBashOperations(
	session: IsolationSessionManager,
	getPolicy: () => ResolvedSandboxPolicy,
): BashOperations {
	return {
		exec: async (command, cwd, { onData, signal, timeout, env }) => {
			if (signal?.aborted) {
				throw new Error("aborted");
			}

			const bashExe = findGitBashExe();
			if (!bashExe) {
				throw new Error("MXC isolation_session: Git Bash not found at C:\\Program Files\\Git\\bin\\bash.exe");
			}

			const sandbox = getPolicy();
			const realCwd = validateCwd(cwd, sandbox);
			const timeoutMs = computeTimeoutMs(timeout);
			const { containerId, metadata } = await session.ensureStarted();

			// Stage the bash script in the ephemeral shared folder to avoid cmd.exe quoting/length bugs.
			fs.mkdirSync(metadata.ephemeralWorkspacePath, { recursive: true });
			const scriptName = `pi-cmd-${crypto.randomBytes(6).toString("hex")}.sh`;
			const scriptPath = path.join(metadata.ephemeralWorkspacePath, scriptName);
			fs.writeFileSync(scriptPath, `${command.replace(/\r\n/g, "\n")}\n`, "utf8");

			try {
				const proc = await spawnInContainer(containerId, {
					command: `call "${bashExe}" "${scriptPath}"`,
					workingDirectory: realCwd,
					inheritDefaultEnvironment: true,
					environment: buildIsolationSessionEnvironment(env),
					...(timeoutMs !== undefined ? { timeoutMs } : {}),
				});
				return await runStreamingProcess(proc, onData, signal, timeout, timeoutMs);
			} finally {
				try {
					fs.rmSync(scriptPath, { force: true });
				} catch {
					// Best-effort cleanup
				}
			}
		},
	};
}

export function createMxcIsolationPowerShellOperations(
	session: IsolationSessionManager,
	getPolicy: () => ResolvedSandboxPolicy,
): BashOperations {
	return {
		exec: async (command, cwd, { onData, signal, timeout, env }) => {
			if (signal?.aborted) {
				throw new Error("aborted");
			}

			const sandbox = getPolicy();
			const realCwd = validateCwd(cwd, sandbox);
			const timeoutMs = computeTimeoutMs(timeout);
			const { containerId } = await session.ensureStarted();

			const proc = await spawnInContainer(containerId, {
				command: buildEncodedPowerShellCommand(command, sandbox.powershellExe, true),
				workingDirectory: realCwd,
				inheritDefaultEnvironment: true,
				environment: buildIsolationSessionEnvironment(env),
				...(timeoutMs !== undefined ? { timeoutMs } : {}),
			});
			return runStreamingProcess(proc, onData, signal, timeout, timeoutMs);
		},
	};
}

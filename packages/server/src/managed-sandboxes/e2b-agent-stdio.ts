import { once } from "node:events";
import { posix as posixPath } from "node:path";
import { Sandbox, type CommandHandle } from "e2b";

const E2B_TIMEOUT_MS = 3_600_000;
const DEFAULT_WORKSPACE_ROOT = "/home/user/workspace";
const DEFAULT_AGENT_ROOT = "/home/user/.zcode/runtime/agent";
const DEFAULT_NODE_ROOT = "/home/user/.zcode/runtime/node24";
const REMOTE_PERSONAL_PROVIDER_CONFIG = "/home/user/.zcode/v2/provider_config.json";
const REMOTE_BUILTIN_PROVIDER_CONFIG = `${DEFAULT_AGENT_ROOT}/provider/zcode-builtin.json`;

function requiredEnvironment(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Missing ${name} for the E2B app-server bridge.`);
  return value;
}

function parseAgentArgs(raw: string | undefined): string[] {
  if (!raw?.trim()) return ["app-server", "--stdio"];
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    throw new Error("ZCODE_MANAGED_AGENT_ARGS_JSON must contain a JSON array of strings.");
  }
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    value.length > 64 ||
    value.some((entry) => typeof entry !== "string" || entry.length > 4096)
  ) {
    throw new Error("ZCODE_MANAGED_AGENT_ARGS_JSON must contain 1–64 bounded string arguments.");
  }
  return value as string[];
}

function assertRemotePath(name: string, value: string, root: string): string {
  const normalized = posixPath.normalize(value);
  if (!posixPath.isAbsolute(normalized) || !normalized.startsWith(`${root}/`)) {
    throw new Error(`${name} is not a safe path under the managed runtime root.`);
  }
  return normalized;
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

async function writeWithBackpressure(stream: NodeJS.WriteStream, text: string): Promise<void> {
  if (!stream.write(text)) await once(stream, "drain");
}

function getExitCode(error: unknown): number | undefined {
  if (!error || typeof error !== "object") return undefined;
  const code = (error as { exitCode?: unknown }).exitCode;
  return typeof code === "number" && Number.isInteger(code) ? code : undefined;
}

async function connectOrStartRemoteAgent(params: {
  sandbox: Sandbox;
  agentKey: string;
  command: string;
  cwd: string;
  envs: Record<string, string>;
}): Promise<CommandHandle<undefined>> {
  const running = await params.sandbox.commands.list();
  const previous = running
    .filter((processInfo) => processInfo.envs.ZCODE_MANAGED_AGENT_KEY === params.agentKey)
    .sort((left, right) => right.pid - left.pid)[0];
  const output = {
    retainOutput: false as const,
    timeoutMs: 0,
    onStdout: (data: string) => writeWithBackpressure(process.stdout, data),
    onStderr: (data: string) => writeWithBackpressure(process.stderr, data),
  };
  if (previous) {
    try {
      process.stderr.write(`[zcode:e2b] Reattaching to app-server pid ${previous.pid}.\n`);
      return await params.sandbox.commands.connect(previous.pid, output);
    } catch (error) {
      // A process can exit between list() and connect(). Only retry with a fresh process for
      // a genuine missing-command response; network/guest failures must not start a duplicate.
      const message = error instanceof Error ? error.message.toLowerCase() : String(error).toLowerCase();
      if (!message.includes("not found") && !message.includes("no such process")) throw error;
    }
  }
  process.stderr.write("[zcode:e2b] Starting app-server in the persistent sandbox.\n");
  return await params.sandbox.commands.run(params.command, {
    ...output,
    background: true,
    stdin: true,
    cwd: params.cwd,
    envs: params.envs,
    shell: ["/bin/bash", "-c"],
    user: "user",
  });
}

async function runBridge(): Promise<number> {
  const sandboxId = requiredEnvironment("ZCODE_MANAGED_SANDBOX_ID");
  const agentKey = requiredEnvironment("ZCODE_MANAGED_AGENT_KEY");
  const workspaceRoot = assertRemotePath(
    "ZCODE_MANAGED_WORKSPACE_ROOT",
    process.env.ZCODE_MANAGED_WORKSPACE_ROOT?.trim() || DEFAULT_WORKSPACE_ROOT,
    "/home/user",
  );
  const agentRoot = assertRemotePath(
    "ZCODE_MANAGED_AGENT_ROOT",
    process.env.ZCODE_MANAGED_AGENT_ROOT?.trim() || DEFAULT_AGENT_ROOT,
    "/home/user/.zcode/runtime",
  );
  const nodeRoot = assertRemotePath(
    "ZCODE_MANAGED_NODE_ROOT",
    process.env.ZCODE_MANAGED_NODE_ROOT?.trim() || DEFAULT_NODE_ROOT,
    "/home/user/.zcode/runtime",
  );
  const nodePath = `${nodeRoot}/bin/node`;
  const agentPath = `${agentRoot}/zcode.cjs`;
  const args = parseAgentArgs(process.env.ZCODE_MANAGED_AGENT_ARGS_JSON);
  const remoteCommand = [nodePath, agentPath, ...args].map(shellQuote).join(" ");
  const sandbox = await Sandbox.connect(sandboxId, { timeoutMs: E2B_TIMEOUT_MS });
  let handle: CommandHandle<undefined> | undefined;
  let detached = false;
  let queuedInput = Promise.resolve();
  let inputError: unknown;
  let requestDetach!: () => void;
  const detachRequested = new Promise<void>((resolveDetach) => {
    requestDetach = resolveDetach;
  });
  const onInput = (chunk: Buffer | string) => {
    if (!handle || detached) return;
    queuedInput = queuedInput.then(async () => {
      if (!detached && handle) await handle.sendStdin(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });
    void queuedInput.catch((error: unknown) => {
      inputError = error;
      requestDetach();
    });
  };
  const onInputEnd = () => requestDetach();
  const onSignal = () => requestDetach();

  try {
    const remoteEnvs: Record<string, string> = {
      HOME: "/home/user",
      PATH: `${nodeRoot}/bin:/usr/local/bin:/usr/bin:/bin`,
      ZCODE_BUILTIN_PROVIDER_CONFIG_FILE: REMOTE_BUILTIN_PROVIDER_CONFIG,
      ZCODE_PERSONAL_PROVIDER_CONFIG_FILE: REMOTE_PERSONAL_PROVIDER_CONFIG,
      ZCODE_RUNTIME_ENV: process.env.ZCODE_RUNTIME_ENV?.trim() || "production",
      ZCODE_AGENT_SERVER_COMMAND: nodePath,
      ZCODE_AGENT_SERVER_ARGS_JSON: JSON.stringify([agentPath, ...args]),
      ZCODE_MANAGED_AGENT_KEY: agentKey,
    };
    handle = await connectOrStartRemoteAgent({
      sandbox,
      agentKey,
      command: remoteCommand,
      cwd: workspaceRoot,
      envs: remoteEnvs,
    });

    process.stdin.on("data", onInput);
    process.stdin.once("end", onInputEnd);
    process.stdin.once("close", onInputEnd);
    process.stdin.resume();
    process.once("SIGTERM", onSignal);
    process.once("SIGINT", onSignal);

    const remoteExit = handle.wait().then(
      (result) => ({ kind: "exit" as const, code: result.exitCode, error: undefined }),
      (error: unknown) => ({ kind: "exit" as const, code: getExitCode(error) ?? 1, error }),
    );
    const outcome = await Promise.race([
      remoteExit,
      detachRequested.then(() => ({ kind: "detach" as const })),
    ]);
    detached = outcome.kind === "detach";
    process.stdin.off("data", onInput);
    process.stdin.off("end", onInputEnd);
    process.stdin.off("close", onInputEnd);
    process.off("SIGTERM", onSignal);
    process.off("SIGINT", onSignal);

    await queuedInput.catch(() => undefined);
    if (inputError && outcome.kind !== "detach") {
      process.stderr.write(
        `[zcode:e2b] stdin forwarding stopped: ${inputError instanceof Error ? inputError.message : String(inputError)}\n`,
      );
    }

    // A local transport disappearing is a detach, not an explicit session close. Do not send
    // EOF or kill the E2B process: app-server and active tool work remain alive in the sandbox.
    await handle.disconnect().catch(() => undefined);
    process.stdin.pause();
    process.stdin.destroy();
    if (outcome.kind === "detach") return 0;
    if (outcome.error) {
      process.stderr.write(
        `[zcode:e2b] app-server exited: ${outcome.error instanceof Error ? outcome.error.message : String(outcome.error)}\n`,
      );
    }
    return outcome.code;
  } catch (error) {
    if (handle) await handle.disconnect().catch(() => undefined);
    process.stdin.pause();
    process.stdin.destroy();
    throw error;
  }
}

void runBridge()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error: unknown) => {
    process.stderr.write(
      `[zcode:e2b] bridge failed: ${error instanceof Error ? error.stack ?? error.message : String(error)}\n`,
    );
    process.exitCode = 1;
  });

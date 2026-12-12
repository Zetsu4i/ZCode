/* eslint-disable max-lines -- Managed E2B lifecycle and encrypted backup transitions are intentionally kept together to preserve authorization and state-flow visibility. */
import { randomBytes, randomUUID, createCipheriv, createDecipheriv, createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { chmod, lstat, mkdir, open, readFile, readdir, realpath } from "node:fs/promises";
import yazl from "yazl";
import yauzl from "yauzl";
import { Emitter } from "@zcode/rpc";
import {
  GuestUnresponsiveError,
  Sandbox,
  SandboxNotFoundError,
} from "e2b";
import { PrismaClient } from "@prisma/client";
import { getAppConfigDir } from "@zcode/services/node";
import type {
  ZCodeAgentCommand,
  ZCodeAgentCommandResolverContext,
} from "@zcode/services/node";
import type {
  IManagedSandboxService,
  ManagedSandboxSummary,
  ManagedSandboxState,
} from "@zcode/services";
import { createServiceLogger } from "@zcode/services/node";
import { createWorkspaceMirror, type WorkspaceMirror } from "./workspaceMirror.js";

const logger = createServiceLogger("managed-e2b-sandbox");
const E2B_TIMEOUT_MS = 3_600_000;
const DEFAULT_PAUSED_RETENTION_MS = 30 * 24 * 60 * 60_000;
const DEFAULT_MAX_SEED_BYTES = 128 * 1024 * 1024;
const DEFAULT_MAX_BACKUP_BYTES = 128 * 1024 * 1024;
const REMOTE_HOME = "/home/user";
const REMOTE_WORKSPACE_ROOT = `${REMOTE_HOME}/workspace`;
const REMOTE_AGENT_ROOT = `${REMOTE_HOME}/.zcode/runtime/agent`;
const REMOTE_NODE_ROOT = `${REMOTE_HOME}/.zcode/runtime/node24`;
const REMOTE_PROVIDER_CONFIG = `${REMOTE_AGENT_ROOT}/provider/zcode-builtin.json`;
const REMOTE_PERSONAL_PROVIDER_CONFIG = `${REMOTE_HOME}/.zcode/v2/provider_config.json`;
const MAX_SEED_FILES = 50_000;
const SKIPPED_SEED_DIRECTORIES = new Set([
  "node_modules",
  ".venv",
  ".cache",
  ".next",
  ".turbo",
  ".output",
  "build",
  "coverage",
  "dist",
  "out",
  "target",
  ".ssh",
  ".aws",
  ".azure",
  ".gcloud",
  ".kube",
]);
const SKIPPED_SECRET_DIRECTORIES = new Set([".ssh", ".aws", ".azure", ".gcloud", ".kube"]);
const OPTIONAL_AGENT_PACKAGES = [
  "playwright-core",
  "koffi",
  "@napi-rs/keyring",
  "@napi-rs/keyring-linux-x64-gnu",
] as const;
const PROVIDER_SECRET_SYNC_ENV = "ZCODE_MANAGED_SANDBOX_SYNC_PERSONAL_PROVIDER_CONFIG";

interface LocalFile {
  localPath: string;
  relativePath: string;
  size: number;
  executable: boolean;
}

interface DbSandboxRow {
  id: string;
  name: string;
  status: string;
  sandboxId: string | null;
  projectId: string | null;
  workspacePath: string;
  createdAt: Date;
  updatedAt: Date;
  lastUsedAt: Date | null;
  _count?: { backups: number };
}

interface EncryptedBackup {
  format: string;
  archive: Uint8Array<ArrayBuffer>;
  archiveIv: string;
  archiveTag: string;
  archiveSha256: string;
  compressedBytes: number;
}

type ManagedSandboxUploadData = string | Uint8Array;

export interface ManagedSandboxServiceOptions {
  zcodeBuiltinProviderConfigFilePath: string;
}

export interface ManagedSandboxServiceController {
  service: IManagedSandboxService;
  resolveAgentCommand(
    context: ZCodeAgentCommandResolverContext,
  ): Promise<ZCodeAgentCommand | null>;
  /** Called only after the session service has verified idle state and released the agent runtime. */
  pauseAfterSessionClosed(params: {
    workspacePath: string;
    workspaceIdentity?: string;
  }): Promise<void>;
  setWorkspaceAuthorizer(
    authorize: (workspacePath: string) => Promise<boolean> | boolean,
  ): void;
  setWorkspaceIdleAuthorizer(
    authorize: (params: { workspacePath: string; workspaceIdentity?: string }) => Promise<boolean> | boolean,
  ): void;
  close(): Promise<void>;
}

function readPositiveIntegerEnv(name: string, fallback: number): number {
  const value = Number.parseInt(process.env[name] ?? "", 10);
  return Number.isFinite(value) && value > 0 ? value : fallback;
}

function resolveDatabaseUrl(): string {
  const explicit = process.env.ZCODE_MANAGED_SANDBOX_DATABASE_URL?.trim();
  if (explicit) return explicit;
  const filePath = join(getAppConfigDir(), "managed-sandboxes.sqlite");
  const databaseUrl = `file:${filePath}`;
  process.env.ZCODE_MANAGED_SANDBOX_DATABASE_URL = databaseUrl;
  return databaseUrl;
}

function resolveSqliteFilePath(databaseUrl: string): string | null {
  if (!databaseUrl.startsWith("file:")) return null;
  const filePath = decodeURIComponent(databaseUrl.slice("file:".length).split("?")[0] ?? "");
  if (!filePath || filePath === ":memory:") return null;
  return isAbsolute(filePath) ? filePath : resolve(process.cwd(), filePath);
}

async function resolveMigrationSchemaPath(): Promise<string> {
  const moduleDirectory = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(moduleDirectory, "prisma/schema.prisma"),
    resolve(moduleDirectory, "../prisma/schema.prisma"),
    resolve(moduleDirectory, "../../prisma/schema.prisma"),
    resolve(process.cwd(), "packages/server/prisma/schema.prisma"),
  ];
  for (const candidate of candidates) {
    try {
      if ((await lstat(candidate)).isFile()) return candidate;
    } catch {
      // Source, bundle, and distribution layouts place the Prisma asset differently.
    }
  }
  throw new Error("Managed sandbox Prisma schema and migrations were not packaged with @zcode/server.");
}

async function resolvePrismaCliPath(): Promise<string> {
  const moduleDirectory = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(moduleDirectory, "../node_modules/.bin/prisma"),
    resolve(moduleDirectory, "../../node_modules/.bin/prisma"),
    resolve(process.cwd(), "packages/server/node_modules/.bin/prisma"),
    resolve(process.cwd(), "node_modules/.bin/prisma"),
  ];
  for (const candidate of candidates) {
    try {
      const path = await realpath(candidate);
      if ((await lstat(path)).isFile()) return path;
    } catch {
      // Source, bundled server, and distribution layouts place the workspace bin at different depths.
    }
  }
  throw new Error("Prisma CLI was not found in the server workspace installation.");
}

async function runPrismaMigrations(databaseUrl: string): Promise<void> {
  const schemaPath = await resolveMigrationSchemaPath();
  const cliPath = await resolvePrismaCliPath();
  execFileSync(cliPath, ["migrate", "deploy", "--schema", schemaPath], {
    env: { ...process.env, ZCODE_MANAGED_SANDBOX_DATABASE_URL: databaseUrl },
    stdio: "inherit",
  });
}

function parseEncryptionKey(raw: string): Buffer {
  const trimmed = raw.trim();
  const decoded = /^[a-f0-9]{64}$/i.test(trimmed)
    ? Buffer.from(trimmed, "hex")
    : Buffer.from(trimmed, "base64");
  if (decoded.length !== 32) {
    throw new Error("ZCODE_MANAGED_SANDBOX_ENCRYPTION_KEY must be 32 bytes (base64 or 64-char hex).");
  }
  return decoded;
}

async function resolveBackupEncryptionKey(): Promise<Buffer> {
  const configured = process.env.ZCODE_MANAGED_SANDBOX_ENCRYPTION_KEY?.trim();
  if (configured) return parseEncryptionKey(configured);

  const keyPath = join(getAppConfigDir(), "managed-sandbox-backup.key");
  await mkdir(dirname(keyPath), { recursive: true });
  try {
    const existing = await readFile(keyPath);
    if (existing.length !== 32) {
      throw new Error("The managed sandbox backup key file is invalid; refusing to replace it.");
    }
    return existing;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }

  const generated = randomBytes(32);
  try {
    const handle = await open(keyPath, "wx", 0o600);
    try {
      await handle.writeFile(generated);
      await handle.sync();
    } finally {
      await handle.close();
    }
    await chmod(keyPath, 0o600).catch(() => undefined);
    return generated;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    const winner = await readFile(keyPath);
    if (winner.length !== 32) throw new Error("The managed sandbox backup key file is invalid.");
    return winner;
  }
}

function encryptArchive(archive: Uint8Array, key: Buffer): EncryptedBackup {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(archive), cipher.final()]);
  return {
    format: "zip-v1",
    archive: new Uint8Array(encrypted),
    archiveIv: iv.toString("base64"),
    archiveTag: cipher.getAuthTag().toString("base64"),
    archiveSha256: createHash("sha256").update(archive).digest("hex"),
    compressedBytes: archive.byteLength,
  };
}

function decryptArchive(backup: EncryptedBackup, key: Buffer): Buffer {
  const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(backup.archiveIv, "base64"));
  decipher.setAuthTag(Buffer.from(backup.archiveTag, "base64"));
  const plaintext = Buffer.concat([decipher.update(backup.archive), decipher.final()]);
  const actualHash = createHash("sha256").update(plaintext).digest("hex");
  if (actualHash !== backup.archiveSha256) throw new Error("Managed sandbox backup integrity check failed.");
  return plaintext;
}

function safeDisplayName(value: string | undefined, workspacePath: string): string {
  const fallback = workspacePath.split(/[\\/]/).filter(Boolean).at(-1) || "ZCode workspace";
  const name = (value ?? fallback)
    .trim()
    .replace(/[\r\n]/g, " ")
    .replaceAll("\u0000", " ")
    .slice(0, 160);
  return name || fallback;
}

function isExcludedWorkspacePath(relativePath: string): boolean {
  const normalized = relativePath.split(sep).join("/");
  const segments = normalized.split("/");
  const fileName = segments.at(-1) ?? "";
  if (segments.some((segment) => SKIPPED_SEED_DIRECTORIES.has(segment))) return true;
  if (segments.some((segment) => SKIPPED_SECRET_DIRECTORIES.has(segment))) return true;
  if (normalized === ".git/config" || normalized === ".git-credentials") return true;
  if ([".npmrc", ".netrc", ".pypirc", ".dockerconfigjson"].includes(fileName)) return true;
  if (/^\.env(?:$|\.)/i.test(fileName)) return true;
  if (/\.(?:pem|key|p12|pfx|keystore|jks)$/i.test(fileName)) return true;
  if (/^(?:id_rsa|id_ed25519|id_ecdsa)(?:\.pub)?$/i.test(fileName)) return true;
  return false;
}

function sanitizeProviderConfig(raw: Uint8Array): Uint8Array {
  const allowSecrets = process.env[PROVIDER_SECRET_SYNC_ENV]?.trim() === "1";
  if (allowSecrets) return raw;
  try {
    const parsed = JSON.parse(Buffer.from(raw).toString("utf8")) as Record<string, unknown>;
    const config = parsed.config as Record<string, unknown> | undefined;
    const providerRules = config?.providerConfigRules as Record<string, unknown> | undefined;
    const providers = providerRules?.providerRules;
    if (providers && typeof providers === "object" && !Array.isArray(providers)) {
      for (const provider of Object.values(providers as Record<string, unknown>)) {
        if (!provider || typeof provider !== "object" || Array.isArray(provider)) continue;
        const providerConfig = provider as Record<string, unknown>;
        const access = providerConfig.access as Record<string, unknown> | undefined;
        if (access && typeof access === "object") {
          delete access.apiKey;
          const managementUrl = access.apiKeyManagementUrl;
          if (typeof managementUrl === "string") access.apiKeyManagementUrl = sanitizeUrl(managementUrl);
        }
        const api = providerConfig.api as Record<string, unknown> | undefined;
        if (api && typeof api === "object") {
          delete api.headers;
          if (typeof api.baseUrl === "string") api.baseUrl = sanitizeUrl(api.baseUrl);
        }
      }
    }
    return Buffer.from(`${JSON.stringify(parsed, null, 2)}\n`, "utf8");
  } catch (error) {
    logger.warn(undefined, "personal provider config could not be sanitized; sending an empty config", {
      error: error instanceof Error ? error.message : String(error),
    });
    return Buffer.from("{}\n", "utf8");
  }
}

function sanitizeUrl(value: string): string {
  try {
    const url = new URL(value);
    url.username = "";
    url.password = "";
    url.search = "";
    url.hash = "";
    return url.toString();
  } catch {
    return value;
  }
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function toSummary(row: DbSandboxRow): ManagedSandboxSummary {
  const state = ["provisioning", "running", "paused", "restoring", "failed"].includes(row.status)
    ? (row.status as ManagedSandboxState)
    : "failed";
  return {
    id: row.id,
    name: row.name,
    workspacePath: row.workspacePath,
    ...(row.projectId ? { projectId: row.projectId } : {}),
    ...(row.sandboxId ? { sandboxId: row.sandboxId } : {}),
    state,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
    ...(row.lastUsedAt ? { lastUsedAt: row.lastUsedAt.toISOString() } : {}),
    backupCount: row._count?.backups ?? 0,
  };
}

function errorCode(error: unknown): string | undefined {
  if (!error || typeof error !== "object") return undefined;
  const code = (error as { code?: unknown }).code;
  return typeof code === "string" ? code : undefined;
}

async function findAgentEntryPath(): Promise<string> {
  const moduleDirectory = dirname(fileURLToPath(import.meta.url));
  const candidates: string[] = [
    resolve(moduleDirectory, "../agent/zcode.cjs"),
    resolve(moduleDirectory, "../../agent/zcode.cjs"),
  ];
  const rawArgs = process.env.ZCODE_AGENT_SERVER_ARGS_JSON?.trim();
  if (rawArgs) {
    try {
      const parsed: unknown = JSON.parse(rawArgs);
      if (Array.isArray(parsed) && typeof parsed[0] === "string") candidates.push(parsed[0]);
    } catch {
      // Ignore invalid deployment hints and try the repository/distribution path.
    }
  }
  let current = process.cwd();
  for (let depth = 0; depth < 8; depth += 1) {
    candidates.push(join(current, "apps", "zcode-cli", "packages", "cli", "dist", "zcode.cjs"));
    candidates.push(join(current, "agent", "zcode.cjs"));
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  for (const candidate of candidates) {
    if (!candidate || !isAbsolute(candidate)) continue;
    try {
      const path = await realpath(candidate);
      const file = await lstat(path);
      if (file.isFile()) return path;
    } catch {
      // Keep searching; direct source mode cannot be uploaded as an executable JS bundle.
    }
  }
  throw new Error(
    "ZCode agent bundle was not found. Build apps/zcode-cli/packages/cli first; E2B requires the existing ZCode app-server bundle.",
  );
}

async function findPackageRoot(packageName: string, anchorPath: string): Promise<string | null> {
  let entry: string;
  try {
    entry = createRequire(anchorPath).resolve(packageName);
  } catch {
    return null;
  }
  let current = dirname(await realpath(entry));
  for (;;) {
    const manifestPath = join(current, "package.json");
    try {
      const manifest = JSON.parse(await readFile(manifestPath, "utf8")) as { name?: unknown };
      if (manifest.name === packageName) return current;
    } catch {
      // Continue toward the package root.
    }
    const parent = dirname(current);
    if (parent === current) return null;
    current = parent;
  }
}

async function collectPackageFiles(
  sourceRoot: string,
  destinationRoot: string,
  files: Array<{ path: string; data: ManagedSandboxUploadData }>,
  seen: Set<string>,
): Promise<void> {
  const realRoot = await realpath(sourceRoot);
  if (seen.has(realRoot)) return;
  seen.add(realRoot);
  const walk = async (directory: string, relativeDirectory: string): Promise<void> => {
    const children = await readdir(directory, { withFileTypes: true });
    for (const child of children) {
      if (child.name === "node_modules" || child.name === ".git") continue;
      const relativePath = relativeDirectory ? join(relativeDirectory, child.name) : child.name;
      const localPath = join(directory, child.name);
      const info = await lstat(localPath);
      if (info.isSymbolicLink()) continue;
      if (info.isDirectory()) {
        await walk(localPath, relativePath);
        continue;
      }
      if (!info.isFile()) continue;
      files.push({ path: `${destinationRoot}/${relativePath.split(sep).join("/")}`, data: await readFile(localPath) });
    }
  };
  await walk(realRoot, "");
}

async function collectWorkspaceFiles(
  workspacePath: string,
  maxBytes: number,
): Promise<{ files: LocalFile[]; totalBytes: number }> {
  const files: LocalFile[] = [];
  let totalBytes = 0;
  const walk = async (directory: string, relativeDirectory: string): Promise<void> => {
    const entries = await readdir(directory, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const relativePath = relativeDirectory ? join(relativeDirectory, entry.name) : entry.name;
      if (isExcludedWorkspacePath(relativePath)) continue;
      if (entry.isDirectory()) {
        if (SKIPPED_SEED_DIRECTORIES.has(entry.name)) continue;
        await walk(join(directory, entry.name), relativePath);
        continue;
      }
      if (!entry.isFile()) continue;
      const localPath = join(directory, entry.name);
      const info = await lstat(localPath);
      totalBytes += info.size;
      if (totalBytes > maxBytes) {
        throw new Error(
          `Workspace exceeds the E2B upload limit (${Math.round(maxBytes / 1024 / 1024)} MiB). Exclude generated or dependency files, then retry.`,
        );
      }
      files.push({
        localPath,
        relativePath,
        size: info.size,
        executable: (info.mode & 0o111) !== 0,
      });
      if (files.length > MAX_SEED_FILES) {
        throw new Error(`Workspace contains more than ${MAX_SEED_FILES} files; E2B upload was stopped.`);
      }
    }
  };
  await walk(workspacePath, "");
  return { files, totalBytes };
}

async function writeEntriesInBatches(
  sandbox: Sandbox,
  entries: Array<{ path: string; data: ManagedSandboxUploadData }>,
): Promise<void> {
  const batch: Array<{ path: string; data: ManagedSandboxUploadData }> = [];
  let batchBytes = 0;
  for (const entry of entries) {
    const size = typeof entry.data === "string" ? Buffer.byteLength(entry.data) : entry.data.byteLength;
    if (batch.length > 0 && (batch.length >= 64 || batchBytes + size > 8 * 1024 * 1024)) {
      await sandbox.files.write(batch, { user: "user" });
      batch.length = 0;
      batchBytes = 0;
    }
    batch.push(entry);
    batchBytes += size;
  }
  if (batch.length > 0) await sandbox.files.write(batch, { user: "user" });
}

async function markRemoteFilesExecutable(sandbox: Sandbox, paths: string[]): Promise<void> {
  if (paths.length === 0) return;
  const encodedPaths = Buffer.from(JSON.stringify(paths), "utf8").toString("base64");
  const script =
    'for (const p of JSON.parse(Buffer.from(process.env.ZCODE_EXECUTABLE_PATHS, "base64").toString("utf8"))) require("node:fs").chmodSync(p, 0o755)';
  await sandbox.commands.run(`node -e ${shellQuote(script)}`, {
    cwd: REMOTE_HOME,
    timeoutMs: 30_000,
    user: "user",
    envs: { ZCODE_EXECUTABLE_PATHS: encodedPaths },
  });
}

async function resolveRemoteNodeVersion(sandbox: Sandbox): Promise<void> {
  const nodePath = `${REMOTE_NODE_ROOT}/bin/node`;
  const result = await sandbox.commands.run(
    `if [ ! -x '${nodePath}' ]; then mkdir -p '${REMOTE_NODE_ROOT}' && curl --fail --location --silent --show-error 'https://nodejs.org/dist/v24.14.0/node-v24.14.0-linux-x64.tar.xz' | tar -xJ --strip-components=1 -C '${REMOTE_NODE_ROOT}'; fi; '${nodePath}' --version`,
    { cwd: REMOTE_HOME, timeoutMs: 300_000, user: "user" },
  );
  const version = result.stdout.trim().split(/\r?\n/).at(-1) ?? "";
  const [major] = version.replace(/^v/, "").split(".").map(Number);
  if (major === undefined || !Number.isInteger(major) || major < 24) {
    throw new Error(`E2B sandbox Node.js must be v24 or newer; received ${version || "unknown"}.`);
  }
}

interface RestoredWorkspaceFile {
  relativePath: string;
  data: Buffer;
  executable: boolean;
}

async function streamToBuffer(stream: NodeJS.ReadableStream, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  for await (const chunk of stream as NodeJS.ReadableStream &
    AsyncIterable<Buffer | Uint8Array | string>) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += bytes.byteLength;
    if (totalBytes > maxBytes) {
      throw new Error(`Workspace archive exceeds ${Math.round(maxBytes / 1024 / 1024)} MiB.`);
    }
    chunks.push(bytes);
  }
  return Buffer.concat(chunks, totalBytes);
}

function normalizeBackupEntryPath(fileName: string): string {
  const normalized = fileName.replace(/\\/g, "/");
  if (normalized.startsWith("/") || /^[a-zA-Z]:/.test(normalized) || normalized.includes("\0")) {
    throw new Error("Managed sandbox backup contains an absolute or invalid path.");
  }
  const segments = normalized.split("/");
  if (segments.at(-1) === "") segments.pop();
  if (segments.length === 0 || segments.some((segment) => !segment || segment === "." || segment === "..")) {
    throw new Error("Managed sandbox backup contains a traversal path.");
  }
  return segments.join("/");
}

async function collectSandboxWorkspaceFiles(
  sandbox: Sandbox,
  maxBytes: number,
): Promise<RestoredWorkspaceFile[]> {
  const files: RestoredWorkspaceFile[] = [];
  let totalBytes = 0;
  const walk = async (remoteDirectory: string): Promise<void> => {
    const entries = await sandbox.files.list(remoteDirectory, { depth: 1, user: "user" });
    for (const entry of entries) {
      const remotePath = entry.path.replace(/\\/g, "/");
      if (!remotePath.startsWith(`${REMOTE_WORKSPACE_ROOT}/`)) {
        throw new Error("E2B workspace listing returned a path outside the workspace root.");
      }
      const relativePath = remotePath.slice(REMOTE_WORKSPACE_ROOT.length + 1);
      const normalizedRelativePath = normalizeBackupEntryPath(relativePath);
      if (isExcludedWorkspacePath(normalizedRelativePath)) continue;
      if (entry.type === "symlink") continue;
      if (entry.type === "dir") {
        await walk(remotePath);
        continue;
      }
      if (entry.type !== "file") continue;
      if (entry.size > maxBytes) {
        throw new Error("A managed E2B workspace file exceeds the backup size limit.");
      }
      totalBytes += entry.size;
      if (totalBytes > maxBytes) {
        throw new Error(`Managed E2B workspace exceeds ${Math.round(maxBytes / 1024 / 1024)} MiB.`);
      }
      const data = Buffer.from(await sandbox.files.read(remotePath, { format: "bytes", user: "user" }));
      if (data.byteLength !== entry.size) {
        throw new Error(`Managed E2B workspace file changed while backing up: ${normalizedRelativePath}`);
      }
      files.push({
        relativePath: normalizedRelativePath,
        data,
        executable: (entry.mode & 0o111) !== 0,
      });
      if (files.length > MAX_SEED_FILES) {
        throw new Error(`Managed E2B workspace contains more than ${MAX_SEED_FILES} files.`);
      }
    }
  };
  await walk(REMOTE_WORKSPACE_ROOT);
  return files;
}

function readWorkspaceZip(archive: Buffer, maxBytes: number): Promise<RestoredWorkspaceFile[]> {
  return new Promise((resolveZip, rejectZip) => {
    yauzl.fromBuffer(
      archive,
      { autoClose: true, decodeStrings: true, lazyEntries: true, validateEntrySizes: true },
      (openError, zipFile) => {
        if (openError || !zipFile) {
          rejectZip(openError ?? new Error("Unable to open managed sandbox backup."));
          return;
        }
        if (zipFile.entryCount > MAX_SEED_FILES) {
          zipFile.close();
          rejectZip(new Error(`Managed sandbox backup contains more than ${MAX_SEED_FILES} files.`));
          return;
        }
        const files: RestoredWorkspaceFile[] = [];
        let totalBytes = 0;
        let settled = false;
        const fail = (error: unknown) => {
          if (settled) return;
          settled = true;
          zipFile.close();
          rejectZip(error instanceof Error ? error : new Error(String(error)));
        };
        zipFile.on("error", fail);
        zipFile.on("end", () => {
          if (settled) return;
          settled = true;
          resolveZip(files);
        });
        zipFile.on("entry", (entry) => {
          let relativePath: string | null;
          try {
            relativePath = normalizeBackupEntryPath(entry.fileName);
            const unixMode = (entry.externalFileAttributes >>> 16) & 0xffff;
            if ((unixMode & 0o170000) === 0o120000) {
              throw new Error("Managed sandbox backups cannot restore symbolic links.");
            }
            if (entry.isEncrypted()) {
              throw new Error("Encrypted ZIP members are not supported in managed sandbox backups.");
            }
            if (!entry.fileName.endsWith("/") && entry.uncompressedSize > maxBytes) {
              throw new Error("A managed sandbox backup file exceeds the restore size limit.");
            }
            if (!entry.fileName.endsWith("/")) totalBytes += entry.uncompressedSize;
            if (totalBytes > maxBytes) {
              throw new Error("Managed sandbox backup exceeds the restore size limit.");
            }
          } catch (error) {
            fail(error);
            return;
          }
          if (
            entry.fileName.endsWith("/") ||
            relativePath === null ||
            isExcludedWorkspacePath(relativePath)
          ) {
            zipFile.readEntry();
            return;
          }
          zipFile.openReadStream(entry, (streamError, stream) => {
            if (streamError || !stream) {
              fail(streamError ?? new Error("Unable to read a managed sandbox backup file."));
              return;
            }
            const chunks: Buffer[] = [];
            let size = 0;
            stream.on("data", (chunk: Buffer | Uint8Array) => {
              size += chunk.byteLength;
              if (size > maxBytes) {
                stream.destroy(new Error("Managed sandbox backup member exceeded the restore limit."));
                return;
              }
              chunks.push(Buffer.from(chunk));
            });
            stream.on("error", fail);
            stream.on("end", () => {
              if (settled) return;
              const unixMode = (entry.externalFileAttributes >>> 16) & 0xffff;
              files.push({
                relativePath,
                data: Buffer.concat(chunks, size),
                executable: (unixMode & 0o111) !== 0,
              });
              zipFile.readEntry();
            });
          });
        });
        zipFile.readEntry();
      },
    );
  });
}

export async function createManagedSandboxService(
  options: ManagedSandboxServiceOptions,
): Promise<ManagedSandboxServiceController> {
  const databaseUrl = resolveDatabaseUrl();
  const databaseFile = resolveSqliteFilePath(databaseUrl);
  if (databaseFile) await mkdir(dirname(databaseFile), { recursive: true });
  await runPrismaMigrations(databaseUrl);
  const encryptionKey = await resolveBackupEncryptionKey();
  const prisma = new PrismaClient({ datasources: { db: { url: databaseUrl } } });
  await prisma.$connect();
  const stateEmitter = new Emitter<ManagedSandboxSummary>();
  const flights = new Map<string, Promise<unknown>>();
  const mirrors = new Map<string, { sandboxId: string; sandbox: Sandbox; mirror: WorkspaceMirror }>();
  const sessionClosedWorkspaces = new Set<string>();
  const requireWorkspaceAuthorizer: { current?: (workspacePath: string) => Promise<boolean> | boolean } = {};
  const requireWorkspaceIdleAuthorizer: {
    current?: (params: { workspacePath: string; workspaceIdentity?: string }) => Promise<boolean> | boolean;
  } = {};
  const maxSeedBytes = readPositiveIntegerEnv("ZCODE_MANAGED_SANDBOX_SEED_MAX_BYTES", DEFAULT_MAX_SEED_BYTES);
  const maxBackupBytes = readPositiveIntegerEnv("ZCODE_MANAGED_SANDBOX_BACKUP_MAX_BYTES", DEFAULT_MAX_BACKUP_BYTES);

  const loadRecord = async (id: string, includeBackups = false) =>
    prisma.managedSandboxProject.findUnique({
      where: { id },
      include: {
        _count: { select: { backups: true } },
        ...(includeBackups ? { backups: { orderBy: { createdAt: "desc" }, take: 1 } } : {}),
      },
    });
  const getAuthorizedWorkspace = async (requestedPath: string): Promise<string> => {
    const trimmedPath = requestedPath.trim();
    if (!trimmedPath || !isAbsolute(trimmedPath)) {
      throw new Error("Managed sandbox workspace path must be absolute.");
    }
    const workspacePath = await realpath(resolve(trimmedPath));
    if (!(await lstat(workspacePath)).isDirectory()) throw new Error("Managed sandbox workspace is not a directory.");
    const authorize = requireWorkspaceAuthorizer.current;
    if (!authorize || !(await authorize(workspacePath))) {
      throw new Error("The requested workspace is not authorized for E2B sandbox management.");
    }
    return workspacePath;
  };

  const runWorkspaceExclusive = <T>(workspacePath: string, operation: () => Promise<T>): Promise<T> => {
    const key = resolve(workspacePath);
    const previous = flights.get(key) ?? Promise.resolve();
    const current = previous.catch(() => undefined).then(operation);
    flights.set(key, current);
    return current.finally(() => {
      if (flights.get(key) === current) flights.delete(key);
    });
  };

  const emitRecord = async (id: string): Promise<ManagedSandboxSummary> => {
    const row = await loadRecord(id);
    if (!row) throw new Error("Managed sandbox record was not found.");
    const summary = toSummary(row as DbSandboxRow);
    stateEmitter.fire(summary);
    return summary;
  };

  const ensureKeyConfigured = () => {
    if (!process.env.E2B_API_KEY?.trim()) {
      throw new Error("E2B_API_KEY is missing from the ZCode server environment.");
    }
  };

  const stopWorkspaceMirror = async (id: string, expectedSandboxId?: string): Promise<void> => {
    const current = mirrors.get(id);
    if (!current || (expectedSandboxId && current.sandboxId !== expectedSandboxId)) return;
    mirrors.delete(id);
    await current.mirror.stop().catch((error: unknown) => {
      logger.warn(undefined, "managed workspace mirror shutdown failed", {
        workspaceId: id,
        error: error instanceof Error ? error.message : String(error),
      });
    });
  };

  const startWorkspaceMirror = async (
    row: DbSandboxRow,
    sandbox: Sandbox,
  ): Promise<void> => {
    const current = mirrors.get(row.id);
    if (current?.sandboxId === sandbox.sandboxId) return;
    if (current) await stopWorkspaceMirror(row.id);
    const mirror = await createWorkspaceMirror({
      sandbox,
      localRoot: row.workspacePath,
      remoteRoot: REMOTE_WORKSPACE_ROOT,
      logger: {
        warn: (traceId, ...args) => logger.warn(traceId, ...args),
        error: (traceId, ...args) => logger.error(traceId, ...args),
      },
    });
    mirrors.set(row.id, { sandboxId: sandbox.sandboxId, sandbox, mirror });
  };

  const createSandbox = async (
    row: DbSandboxRow,
    restoreLatestBackup: boolean,
    seedLocalWorkspace: boolean,
  ): Promise<ManagedSandboxSummary> => {
    ensureKeyConfigured();
    const template = process.env.ZCODE_E2B_TEMPLATE_ID?.trim() || "base";
    const pausedRetentionMs = readPositiveIntegerEnv(
      "ZCODE_E2B_PAUSED_RETENTION_MS",
      DEFAULT_PAUSED_RETENTION_MS,
    );
    await prisma.managedSandboxProject.update({ where: { id: row.id }, data: { status: "provisioning" } });
    let sandbox: Sandbox | undefined;
    try {
      sandbox = await Sandbox.create(template, {
        timeoutMs: E2B_TIMEOUT_MS,
        metadata: { managedBy: "zcode", workspaceId: row.id },
        lifecycle: { onTimeout: "pause", autoResume: false, pausedRetentionMs },
      });
      await installRuntime(sandbox);
      if (restoreLatestBackup) {
        const latest = await prisma.managedSandboxBackup.findFirst({
          where: { projectId: row.id },
          orderBy: { createdAt: "desc" },
        });
        if (latest) await restoreBackupArchive(sandbox, latest as EncryptedBackup, encryptionKey);
        else if (seedLocalWorkspace) await seedWorkspace(sandbox, row.workspacePath, maxSeedBytes);
      } else if (seedLocalWorkspace) {
        await seedWorkspace(sandbox, row.workspacePath, maxSeedBytes);
      }
      await startWorkspaceMirror(row, sandbox);
      const updated = await prisma.managedSandboxProject.update({
        where: { id: row.id },
        data: { sandboxId: sandbox.sandboxId, status: "running", lastUsedAt: new Date() },
        include: { _count: { select: { backups: true } } },
      });
      const summary = toSummary(updated as DbSandboxRow);
      stateEmitter.fire(summary);
      return summary;
    } catch (error) {
      await stopWorkspaceMirror(row.id).catch(() => undefined);
      if (sandbox) await sandbox.kill().catch(() => undefined);
      await prisma.managedSandboxProject.update({
        where: { id: row.id },
        data: { sandboxId: null, status: "failed" },
      }).catch(() => undefined);
      throw error;
    }
  };

  const connectExistingSandbox = async (row: DbSandboxRow): Promise<Sandbox | null> => {
    if (!row.sandboxId) return null;
    try {
      return await Sandbox.connect(row.sandboxId, { timeoutMs: E2B_TIMEOUT_MS });
    } catch (error) {
      if (error instanceof GuestUnresponsiveError) {
        return Sandbox.connect(row.sandboxId, { timeoutMs: E2B_TIMEOUT_MS, onResume: "reboot" });
      }
      if (error instanceof SandboxNotFoundError || errorCode(error) === "sandbox_not_found") return null;
      throw error;
    }
  };

  const activateRecord = async (
    row: DbSandboxRow,
    restoreIfMissing: boolean,
    seedIfNoBackup: boolean,
  ): Promise<ManagedSandboxSummary> => {
    ensureKeyConfigured();
    const connected = await connectExistingSandbox(row);
    if (!connected) return createSandbox(row, restoreIfMissing, seedIfNoBackup);
    try {
      await installRuntime(connected);
      await startWorkspaceMirror(row, connected);
      const updated = await prisma.managedSandboxProject.update({
        where: { id: row.id },
        data: { status: "running", lastUsedAt: new Date() },
        include: { _count: { select: { backups: true } } },
      });
      const summary = toSummary(updated as DbSandboxRow);
      stateEmitter.fire(summary);
      return summary;
    } catch (error) {
      await stopWorkspaceMirror(row.id, connected.sandboxId).catch(() => undefined);
      throw error;
    }
  };

  const ensureWorkspace = async (input: {
    workspacePath: string;
    projectId?: string;
    name?: string;
  }): Promise<ManagedSandboxSummary> => {
    ensureKeyConfigured();
    const workspacePath = await getAuthorizedWorkspace(input.workspacePath);
    return runWorkspaceExclusive(workspacePath, async () => {
      sessionClosedWorkspaces.delete(workspacePath);
      let row = await prisma.managedSandboxProject.findUnique({ where: { workspacePath } });
      if (!row) {
        const id = randomUUID();
        try {
          row = await prisma.managedSandboxProject.create({
            data: {
              id,
              name: safeDisplayName(input.name, workspacePath),
              status: "provisioning",
              workspacePath,
              ...(input.projectId ? { projectId: input.projectId } : {}),
            },
          });
        } catch (error) {
          if (errorCode(error) !== "P2002") throw error;
          row = await prisma.managedSandboxProject.findUnique({ where: { workspacePath } });
          if (!row) throw error;
        }
      } else if (input.projectId && row.projectId !== input.projectId) {
        row = await prisma.managedSandboxProject.update({
          where: { id: row.id },
          data: { projectId: input.projectId, name: safeDisplayName(input.name, workspacePath) },
        });
      }
      return activateRecord(row as DbSandboxRow, true, !row.sandboxId);
    });
  };

  const list = async (): Promise<ManagedSandboxSummary[]> => {
    const rows = await prisma.managedSandboxProject.findMany({
      include: { _count: { select: { backups: true } } },
      orderBy: { updatedAt: "desc" },
    });
    const visible: ManagedSandboxSummary[] = [];
    for (const row of rows) {
      try {
        await getAuthorizedWorkspace(row.workspacePath);
        visible.push(toSummary(row as DbSandboxRow));
      } catch {
        // Persisted paths can outlive an authorization root; do not disclose them via list().
      }
    }
    return visible;
  };

  const restore = async (input: { id: string }): Promise<ManagedSandboxSummary> => {
    ensureKeyConfigured();
    const row = await loadRecord(input.id);
    if (!row) throw new Error("Managed sandbox record was not found.");
    const workspacePath = await getAuthorizedWorkspace(row.workspacePath);
    return runWorkspaceExclusive(workspacePath, async () => {
      sessionClosedWorkspaces.delete(workspacePath);
      const current = (await loadRecord(input.id)) as DbSandboxRow | null;
      if (!current) throw new Error("Managed sandbox record was not found.");
      return activateRecord(current, true, !current.sandboxId);
    });
  };

  const pauseOneLocked = async (id: string, workspacePath: string): Promise<void> => {
    if (!sessionClosedWorkspaces.has(workspacePath)) {
      throw new Error("A managed sandbox can only pause after its session has closed and the agent is idle.");
    }
    const row = await loadRecord(id);
    if (!row) throw new Error("Managed sandbox record was not found.");
    const current = row as DbSandboxRow;
    if (!current.sandboxId) {
      await prisma.managedSandboxProject.update({ where: { id }, data: { status: "paused" } });
      sessionClosedWorkspaces.delete(workspacePath);
      await emitRecord(id);
      return;
    }
    ensureKeyConfigured();
    let sandbox = mirrors.get(id)?.sandbox;
    if (!sandbox || mirrors.get(id)?.sandboxId !== current.sandboxId) {
      sandbox = (await connectExistingSandbox(current)) ?? undefined;
    }
    if (!sandbox) {
      await prisma.managedSandboxProject.update({ where: { id }, data: { status: "paused", sandboxId: null } });
      sessionClosedWorkspaces.delete(workspacePath);
      await stopWorkspaceMirror(id);
      await emitRecord(id);
      return;
    }
    const mirror = mirrors.get(id)?.sandboxId === current.sandboxId ? mirrors.get(id) : undefined;
    try {
      await mirror?.mirror.flush();
      // Stop watchers only after the final reconciliation. The command bridge has already been
      // released by the session service, so no agent-side writes can race the backup.
      if (mirror) {
        await mirror.mirror.stop();
        mirrors.delete(id);
      }
      await createWorkspaceBackup(sandbox, id, encryptionKey, maxBackupBytes);
      await sandbox.pause({ strict: true });
      await prisma.managedSandboxProject.update({ where: { id }, data: { status: "paused" } });
      sessionClosedWorkspaces.delete(workspacePath);
      await emitRecord(id);
    } catch (error) {
      await prisma.managedSandboxProject.update({ where: { id }, data: { status: "running" } }).catch(() => undefined);
      if (mirror && !mirrors.has(id)) {
        await startWorkspaceMirror(current, sandbox).catch((mirrorError: unknown) => {
          logger.warn(undefined, "managed workspace mirror could not restart after pause failure", {
            workspaceId: id,
            error: mirrorError instanceof Error ? mirrorError.message : String(mirrorError),
          });
        });
      }
      throw error;
    }
  };

  const pauseAfterSessionClosed = async (params: {
    workspacePath: string;
    workspaceIdentity?: string;
  }): Promise<void> => {
    const workspacePath = await getAuthorizedWorkspace(params.workspacePath);
    await runWorkspaceExclusive(workspacePath, async () => {
      const authorizeIdle = requireWorkspaceIdleAuthorizer.current;
      if (
        !authorizeIdle ||
        !(await authorizeIdle({
          workspacePath,
          ...(params.workspaceIdentity ? { workspaceIdentity: params.workspaceIdentity } : {}),
        }))
      ) {
        return;
      }
      const row = await prisma.managedSandboxProject.findUnique({ where: { workspacePath } });
      if (!row || row.status === "paused") return;
      sessionClosedWorkspaces.add(workspacePath);
      try {
        await pauseOneLocked(row.id, workspacePath);
      } catch (error) {
        sessionClosedWorkspaces.delete(workspacePath);
        throw error;
      }
    });
  };

  const pause = async (input: { id: string }): Promise<void> => {
    const row = await loadRecord(input.id);
    if (!row) throw new Error("Managed sandbox record was not found.");
    const current = row as DbSandboxRow;
    const workspacePath = await getAuthorizedWorkspace(current.workspacePath);
    if (current.status === "paused") return;
    const authorizeIdle = requireWorkspaceIdleAuthorizer.current;
    if (!authorizeIdle || !(await authorizeIdle({ workspacePath }))) {
      throw new Error("Managed sandbox pause requires an idle workspace session projection.");
    }
    await runWorkspaceExclusive(workspacePath, async () => {
      const authorizeIdleNow = requireWorkspaceIdleAuthorizer.current;
      if (!authorizeIdleNow || !(await authorizeIdleNow({ workspacePath }))) {
        throw new Error("Managed sandbox pause was canceled because the workspace is no longer idle.");
      }
      sessionClosedWorkspaces.add(workspacePath);
      try {
        await pauseOneLocked(input.id, workspacePath);
      } catch (error) {
        sessionClosedWorkspaces.delete(workspacePath);
        throw error;
      }
    });
  };

  const publicService: IManagedSandboxService = {
    ensureWorkspace,
    list,
    restore,
    pause,
    onDidChange: stateEmitter.event,
  };

  const controller: ManagedSandboxServiceController = {
    service: publicService,
    setWorkspaceAuthorizer(authorize) {
      requireWorkspaceAuthorizer.current = authorize;
    },
    setWorkspaceIdleAuthorizer(authorize) {
      requireWorkspaceIdleAuthorizer.current = authorize;
    },
    async resolveAgentCommand(context) {
      const resolvedPath = await realpath(resolve(context.workspacePath)).catch(() => resolve(context.workspacePath));
      let row = await prisma.managedSandboxProject.findUnique({ where: { workspacePath: resolvedPath } });
      if (!row) {
        const autoCreate =
          context.resolutionMode !== "probe" &&
          process.env.ZCODE_MANAGED_E2B_AUTO_CREATE?.trim() === "1";
        if (!process.env.E2B_API_KEY?.trim() || !autoCreate) return null;
        try {
          await getAuthorizedWorkspace(resolvedPath);
        } catch {
          // Workspaces outside the explicitly authorized roots keep using the local runtime.
          return null;
        }
        await ensureWorkspace({ workspacePath: resolvedPath });
        row = await prisma.managedSandboxProject.findUnique({ where: { workspacePath: resolvedPath } });
      }
      if (!row) return null;
      const workspacePath = await getAuthorizedWorkspace(row.workspacePath);
      const remoteArgs = ["app-server", "--stdio"];
      if (context.presentationSurface === "desktop") remoteArgs.push("--surface", "desktop");
      const managedAgentKey = createHash("sha256")
        .update(`${workspacePath}\0${context.workspaceIdentity ?? ""}\0${context.lane ?? "primary"}`)
        .digest("hex");
      const helper = await findE2BAgentHelperPath();
      if (context.resolutionMode === "probe") {
        if (!row.sandboxId || row.status === "failed" || row.status === "provisioning") return null;
        return {
          command: process.execPath,
          args: [helper],
          cwd: process.cwd(),
          env: {
            ZCODE_MANAGED_SANDBOX_ID: row.sandboxId,
            ZCODE_MANAGED_AGENT_KEY: managedAgentKey,
            ZCODE_MANAGED_WORKSPACE_ROOT: REMOTE_WORKSPACE_ROOT,
            ZCODE_MANAGED_AGENT_ROOT: REMOTE_AGENT_ROOT,
            ZCODE_MANAGED_NODE_ROOT: REMOTE_NODE_ROOT,
            ZCODE_MANAGED_AGENT_ARGS_JSON: JSON.stringify(remoteArgs),
          },
        };
      }
      return runWorkspaceExclusive(workspacePath, async () => {
        sessionClosedWorkspaces.delete(workspacePath);
        const current = (await prisma.managedSandboxProject.findUnique({
          where: { workspacePath },
        })) as DbSandboxRow | null;
        if (!current) return null;
        const summary = await activateRecord(current, true, !current.sandboxId);
        if (!summary.sandboxId) throw new Error("Managed E2B sandbox has no resumable sandbox ID.");
        return {
          command: process.execPath,
          args: [helper],
          cwd: process.cwd(),
          env: {
            ZCODE_MANAGED_SANDBOX_ID: summary.sandboxId,
            ZCODE_MANAGED_AGENT_KEY: managedAgentKey,
            ZCODE_MANAGED_WORKSPACE_ROOT: REMOTE_WORKSPACE_ROOT,
            ZCODE_MANAGED_AGENT_ROOT: REMOTE_AGENT_ROOT,
            ZCODE_MANAGED_NODE_ROOT: REMOTE_NODE_ROOT,
            ZCODE_MANAGED_AGENT_ARGS_JSON: JSON.stringify(remoteArgs),
          },
        };
      });
    },
    pauseAfterSessionClosed,
    async close() {
      const activeMirrors = [...mirrors.entries()];
      mirrors.clear();
      await Promise.allSettled(
        activeMirrors.map(async ([id, entry]) => {
          await entry.mirror.stop();
          logger.info(undefined, "managed workspace mirror stopped without pausing sandbox", {
            workspaceId: id,
            sandboxId: entry.sandboxId,
          });
        }),
      );
      await prisma.$disconnect();
    },
  };

  return controller;

  async function installRuntime(sandbox: Sandbox): Promise<void> {
    await resolveRemoteNodeVersion(sandbox);
    await sandbox.commands.run(`mkdir -p '${REMOTE_WORKSPACE_ROOT}' '${REMOTE_AGENT_ROOT}/provider' '${REMOTE_HOME}/.zcode/v2'`, {
      cwd: REMOTE_HOME,
      timeoutMs: 30_000,
      user: "user",
    });
    const entries: Array<{ path: string; data: ManagedSandboxUploadData }> = [];
    const agentEntry = await findAgentEntryPath();
    entries.push({ path: `${REMOTE_AGENT_ROOT}/zcode.cjs`, data: await readFile(agentEntry) });
    entries.push({
      path: REMOTE_PROVIDER_CONFIG,
      data: await readFile(options.zcodeBuiltinProviderConfigFilePath),
    });
    const personalConfigPath = join(getAppConfigDir(), "provider_config.json");
    try {
      entries.push({
        path: REMOTE_PERSONAL_PROVIDER_CONFIG,
        data: sanitizeProviderConfig(await readFile(personalConfigPath)),
      });
    } catch (error) {
      if (errorCode(error) !== "ENOENT") throw error;
      entries.push({ path: REMOTE_PERSONAL_PROVIDER_CONFIG, data: "{}\n" });
    }

    for (const packageName of OPTIONAL_AGENT_PACKAGES) {
      const packageRoot = await findPackageRoot(packageName, agentEntry);
      if (!packageRoot) continue;
      await collectPackageFiles(packageRoot, `${REMOTE_AGENT_ROOT}/node_modules/${packageName}`, entries, new Set());
    }
    await writeEntriesInBatches(sandbox, entries);
  }

  async function seedWorkspace(sandbox: Sandbox, workspacePath: string, maxBytes: number): Promise<void> {
    const root = await realpath(workspacePath);
    const collected = await collectWorkspaceFiles(root, maxBytes);
    await sandbox.commands.run(`mkdir -p '${REMOTE_WORKSPACE_ROOT}'`, {
      cwd: REMOTE_HOME,
      timeoutMs: 30_000,
      user: "user",
    });
    const entries: Array<{ path: string; data: ManagedSandboxUploadData }> = [];
    const executablePaths: string[] = [];
    for (const file of collected.files) {
      const safeRelative = file.relativePath.split(sep).join("/");
      if (safeRelative.startsWith("../") || safeRelative === "..") {
        throw new Error("Workspace file path escaped its root; upload was refused.");
      }
      const remotePath = `${REMOTE_WORKSPACE_ROOT}/${safeRelative}`;
      entries.push({ path: remotePath, data: await readFile(file.localPath) });
      if (file.executable) executablePaths.push(remotePath);
      if (entries.length >= 64) {
        await writeEntriesInBatches(sandbox, entries);
        entries.length = 0;
      }
    }
    if (entries.length > 0) await writeEntriesInBatches(sandbox, entries);
    await markRemoteFilesExecutable(sandbox, executablePaths);
    logger.info(undefined, "uploaded workspace files to managed sandbox", {
      workspaceFileCount: collected.files.length,
      workspaceBytes: collected.totalBytes,
    });
  }

  async function createWorkspaceBackup(
    sandbox: Sandbox,
    projectId: string,
    key: Buffer,
    maxBytes: number,
  ): Promise<void> {
    const files = await collectSandboxWorkspaceFiles(sandbox, maxBytes);
    const zip = new yazl.ZipFile();
    for (const file of files) {
      zip.addBuffer(file.data, file.relativePath, {
        compress: true,
        compressionLevel: 6,
        mode: file.executable ? 0o100755 : 0o100644,
      });
    }
    zip.end();
    const content = await streamToBuffer(zip.outputStream, maxBytes);
    const encrypted = encryptArchive(content, key);
    await prisma.managedSandboxBackup.create({
      data: {
        id: randomUUID(),
        projectId,
        format: "zip-v1",
        archive: encrypted.archive,
        archiveIv: encrypted.archiveIv,
        archiveTag: encrypted.archiveTag,
        archiveSha256: encrypted.archiveSha256,
        compressedBytes: encrypted.compressedBytes,
      },
    });
    const retained = await prisma.managedSandboxBackup.findMany({
      where: { projectId },
      orderBy: { createdAt: "desc" },
      skip: 5,
      select: { id: true },
    });
    if (retained.length > 0) {
      await prisma.managedSandboxBackup.deleteMany({
        where: { id: { in: retained.map((backup) => backup.id) } },
      });
    }
  }

  async function restoreBackupArchive(
    sandbox: Sandbox,
    backup: EncryptedBackup,
    key: Buffer,
  ): Promise<void> {
    if (backup.format !== "zip-v1") {
      throw new Error(`Unsupported managed sandbox backup format: ${backup.format}`);
    }
    const archive = decryptArchive(backup, key);
    const files = await readWorkspaceZip(archive, maxBackupBytes);
    const entries: Array<{ path: string; data: ManagedSandboxUploadData }> = [];
    const executablePaths: string[] = [];
    for (const file of files) {
      const remotePath = `${REMOTE_WORKSPACE_ROOT}/${file.relativePath}`;
      entries.push({ path: remotePath, data: file.data });
      if (file.executable) executablePaths.push(remotePath);
    }
    await writeEntriesInBatches(sandbox, entries);
    await markRemoteFilesExecutable(sandbox, executablePaths);
  }
}

async function findE2BAgentHelperPath(): Promise<string> {
  const bundled = resolve(dirname(fileURLToPath(import.meta.url)), "e2b-agent-stdio.js");
  try {
    const file = await lstat(bundled);
    if (file.isFile()) return bundled;
  } catch {
    // Monorepo dev fallback.
  }
  const sourceCandidates = [
    resolve(process.cwd(), "packages/server/dist/e2b-agent-stdio.js"),
    resolve(process.cwd(), "dist/e2b-agent-stdio.js"),
  ];
  for (const candidate of sourceCandidates) {
    try {
      if ((await lstat(candidate)).isFile()) return candidate;
    } catch {
      // Continue.
    }
  }
  throw new Error("The E2B agent stdio bridge was not built; rebuild @zcode/server.");
}

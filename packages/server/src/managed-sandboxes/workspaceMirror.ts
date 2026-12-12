import { createHash, randomUUID } from "node:crypto";
import { chmod, lstat, mkdir, readFile, readdir, realpath, rename, rm, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import chokidar, { type FSWatcher } from "chokidar";
import type { FilesystemEvent, Sandbox } from "e2b";
import type { WatchHandle } from "e2b";

const SKIPPED_DIRECTORIES = new Set([
  "node_modules",
  ".venv",
  ".cache",
  ".next",
  ".turbo",
  "coverage",
  ".ssh",
  ".aws",
  ".azure",
  ".gcloud",
  ".kube",
]);
const MAX_SYNC_FILE_BYTES = 32 * 1024 * 1024;

export interface WorkspaceMirror {
  flush(): Promise<void>;
  stop(): Promise<void>;
}

export interface WorkspaceMirrorOptions {
  sandbox: Sandbox;
  localRoot: string;
  remoteRoot: string;
  logger: {
    warn(traceId: undefined, ...args: unknown[]): void;
    error(traceId: undefined, ...args: unknown[]): void;
  };
}

function hashBytes(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function isExcluded(relativePath: string): boolean {
  const normalized = relativePath.split(/[\\/]/).join("/");
  const parts = normalized.split("/");
  const fileName = parts.at(-1) ?? "";
  if (parts.some((part) => SKIPPED_DIRECTORIES.has(part))) return true;
  if (normalized === ".git/config" || normalized === ".git-credentials") return true;
  if ([".npmrc", ".netrc", ".pypirc", ".dockerconfigjson"].includes(fileName)) return true;
  if (/^\.env(?:$|\.)/i.test(fileName)) return true;
  if (/\.(?:pem|key|p12|pfx|keystore|jks)$/i.test(fileName)) return true;
  if (/^(?:id_rsa|id_ed25519|id_ecdsa)(?:\.pub)?$/i.test(fileName)) return true;
  return false;
}

function normalizeWorkspaceRelativePath(value: string): string | null {
  const normalized = value.replace(/\\/g, "/").replace(/^\.\//, "");
  if (!normalized || normalized.startsWith("/") || normalized.includes("\0")) return null;
  const parts = normalized.split("/");
  if (parts.some((part) => !part || part === "." || part === "..")) return null;
  return normalized;
}

function isInside(parent: string, candidate: string): boolean {
  const rel = relative(resolve(parent), resolve(candidate));
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function quoteShell(value: string): string {
  return `"${value.replace(/["\\$`]/g, "\\$&")}"`;
}

function makeConflictPath(localPath: string): string {
  return `${localPath}.e2b-conflict-${Date.now()}-${randomUUID().slice(0, 8)}`;
}

async function isSafeLocalPath(root: string, candidate: string): Promise<boolean> {
  if (!isInside(root, candidate)) return false;
  const rel = relative(root, candidate);
  let current = root;
  const segments = rel.split(sep).filter(Boolean);
  for (let index = 0; index < segments.length; index += 1) {
    current = join(current, segments[index]!);
    try {
      const info = await lstat(current);
      if (info.isSymbolicLink()) return false;
      if (index < segments.length - 1 && !info.isDirectory()) return false;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return true;
      throw error;
    }
  }
  return true;
}

async function ensureSafeParent(root: string, destination: string): Promise<void> {
  if (!isInside(root, destination)) throw new Error("Workspace sync path escaped its root.");
  const parent = dirname(destination);
  const rel = relative(root, parent);
  let current = root;
  for (const segment of rel.split(sep).filter(Boolean)) {
    current = join(current, segment);
    try {
      const info = await lstat(current);
      if (info.isSymbolicLink() || !info.isDirectory()) {
        throw new Error(`Refusing to sync through a non-directory path: ${current}`);
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      await mkdir(current);
    }
  }
}

async function readLocalHash(filePath: string): Promise<string | null> {
  try {
    const info = await lstat(filePath);
    if (!info.isFile() || info.isSymbolicLink()) return null;
    return hashBytes(await readFile(filePath));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
}

export async function createWorkspaceMirror(options: WorkspaceMirrorOptions): Promise<WorkspaceMirror> {
  const localRoot = await realpath(options.localRoot);
  const remoteRoot = options.remoteRoot.replace(/\\/g, "/").replace(/\/$/, "");
  const lastSyncedHash = new Map<string, string | null>();
  const pathFlights = new Map<string, Promise<void>>();
  const localQueue = new Map<string, Promise<void>>();
  let localWatcher: FSWatcher | undefined;
  let remoteWatcher: WatchHandle | undefined;
  let stopped = false;
  let initializing = true;
  const queuedLocalEvents: Array<{ event: string; filePath: string }> = [];
  const queuedRemoteEvents: FilesystemEvent[] = [];

  const toRemotePath = (relativePath: string) => `${remoteRoot}/${relativePath.split(/[\\/]/).join("/")}`;
  const toLocalPath = (relativePath: string) => resolve(localRoot, relativePath);

  const queuePath = (relativePath: string, work: () => Promise<void>): Promise<void> => {
    const previous = pathFlights.get(relativePath) ?? Promise.resolve();
    const current = previous
      .catch(() => undefined)
      .then(async () => {
        if (!stopped) await work();
      })
      .finally(() => {
        if (pathFlights.get(relativePath) === current) pathFlights.delete(relativePath);
      });
    pathFlights.set(relativePath, current);
    return current;
  };

  const hasRemotePathObstruction = async (remotePath: string): Promise<boolean> => {
    const relativePath = remotePath.slice(remoteRoot.length + 1);
    const parts = normalizeWorkspaceRelativePath(relativePath)?.split("/");
    if (!parts) return true;
    for (let index = 0; index < parts.length; index += 1) {
      const current = `${remoteRoot}/${parts.slice(0, index + 1).join("/")}`;
      let info;
      try {
        info = await options.sandbox.files.getInfo(current, { user: "user" });
      } catch (error) {
        if (
          (error as NodeJS.ErrnoException).code === "ENOENT" ||
          (error instanceof Error && /not found/i.test(error.message))
        ) {
          return false;
        }
        throw error;
      }
      if (info.type === "symlink") return true;
      if (index < parts.length - 1 && info.type !== "dir") return true;
      if (index === parts.length - 1 && info.type === "dir") return true;
    }
    return false;
  };

  const uploadLocalPath = async (relativePath: string): Promise<void> => {
    const safeRelativePath = normalizeWorkspaceRelativePath(relativePath);
    if (stopped || !safeRelativePath || isExcluded(safeRelativePath)) return;
    relativePath = safeRelativePath;
    const localPath = toLocalPath(relativePath);
    if (!(await isSafeLocalPath(localRoot, localPath))) return;
    let info;
    try {
      info = await lstat(localPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      const remotePath = toRemotePath(relativePath);
      if (await hasRemotePathObstruction(remotePath)) {
        options.logger.warn(undefined, "refusing to mirror a local file removal through an E2B symlink or type conflict", {
          relativePath,
        });
        return;
      }
      await options.sandbox.files.remove(remotePath, { user: "user" }).catch(() => undefined);
      lastSyncedHash.set(relativePath, null);
      return;
    }
    if (info.isSymbolicLink()) return;
    if (info.isDirectory()) return;
    if (!info.isFile()) return;
    if (info.size > MAX_SYNC_FILE_BYTES) {
      options.logger.warn(undefined, "workspace file exceeds the managed sandbox sync limit", {
        relativePath,
        size: info.size,
        maxBytes: MAX_SYNC_FILE_BYTES,
      });
      return;
    }
    const bytes = await readFile(localPath);
    const hash = hashBytes(bytes);
    if (hash === lastSyncedHash.get(relativePath)) return;
    const remotePath = toRemotePath(relativePath);
    if (await hasRemotePathObstruction(remotePath)) {
      options.logger.warn(undefined, "refusing to mirror a local file through an E2B symlink or type conflict", {
        relativePath,
      });
      return;
    }
    await options.sandbox.files.write(remotePath, bytes, { user: "user" });
    if ((info.mode & 0o111) !== 0) {
      await options.sandbox.commands.run(`chmod u+x -- ${quoteShell(remotePath)}`, {
        cwd: "/home/user",
        timeoutMs: 30_000,
        user: "user",
      });
    }
    lastSyncedHash.set(relativePath, hash);
  };

  const downloadRemotePath = async (relativePath: string, event?: FilesystemEvent): Promise<void> => {
    const safeRelativePath = normalizeWorkspaceRelativePath(relativePath);
    if (stopped || !safeRelativePath || isExcluded(safeRelativePath)) return;
    relativePath = safeRelativePath;
    const localPath = toLocalPath(relativePath);
    if (!(await isSafeLocalPath(localRoot, localPath))) return;
    const remotePath = toRemotePath(relativePath);

    let info = event?.entry;
    if (!info && event?.type !== "remove") {
      try {
        info = await options.sandbox.files.getInfo(remotePath, { user: "user" });
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
        throw error;
      }
    }
    if (event?.type === "remove") {
      // Watch events can be delayed behind startup reconciliation. If the remote path exists again,
      // process its current state instead of applying a stale delete to the local workspace.
      if (await options.sandbox.files.exists(remotePath, { user: "user" })) {
        await downloadRemotePath(relativePath);
        return;
      }
      const localHash = await readLocalHash(localPath);
      const baseline = lastSyncedHash.get(relativePath);
      if (localHash === null) {
        lastSyncedHash.set(relativePath, null);
      } else if (baseline !== null && baseline !== undefined && localHash === baseline) {
        await rm(localPath, { force: true, recursive: false }).catch((error: unknown) => {
          if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
        });
        lastSyncedHash.set(relativePath, null);
      } else {
        // Preserve untracked or newer local content, then republish it instead of letting a
        // delayed remote delete remove a file the mirror has not proven to be unchanged.
        options.logger.warn(undefined, "remote delete conflicted with local workspace content; keeping and resyncing local file", {
          relativePath,
        });
        await uploadLocalPath(relativePath);
      }
      return;
    }
    if (info?.type === "symlink") return;
    if (info?.type === "dir") {
      try {
        const existing = await lstat(localPath);
        if (!existing.isDirectory() || existing.isSymbolicLink()) {
          options.logger.warn(undefined, "remote directory conflicts with a local non-directory path; keeping local path", {
            relativePath,
          });
          return;
        }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
      await ensureSafeParent(localRoot, join(localPath, "placeholder"));
      await mkdir(localPath, { recursive: true });
      return;
    }
    if (info?.type !== "file" || (info.size ?? 0) > MAX_SYNC_FILE_BYTES) return;

    const bytes = await options.sandbox.files.read(remotePath, { format: "bytes", user: "user" });
    const hash = hashBytes(bytes);
    const localHash = await readLocalHash(localPath);
    if (hash === localHash) {
      lastSyncedHash.set(relativePath, hash);
      return;
    }
    const baseline = lastSyncedHash.get(relativePath);
    if (localHash !== null && baseline !== undefined && localHash !== baseline) {
      // Preserve both versions rather than silently overwriting an edit made on the host.
      const conflictPath = makeConflictPath(localPath);
      await ensureSafeParent(localRoot, conflictPath);
      await writeFile(conflictPath, bytes, { flag: "wx" });
      options.logger.warn(undefined, "workspace sync conflict preserved as a sibling file", {
        relativePath,
        conflictPath: relative(localRoot, conflictPath),
      });
      return;
    }

    await ensureSafeParent(localRoot, localPath);
    try {
      const existing = await lstat(localPath);
      if (!existing.isFile() || existing.isSymbolicLink()) {
        const conflictPath = makeConflictPath(localPath);
        await writeFile(conflictPath, bytes, {
          flag: "wx",
          mode: (info.mode & 0o111) !== 0 ? 0o755 : 0o644,
        });
        options.logger.warn(undefined, "remote file type conflict preserved as a sibling file", {
          relativePath,
          conflictPath: relative(localRoot, conflictPath),
        });
        return;
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    const temporaryPath = `${localPath}.e2b-sync-${process.pid}-${Date.now()}`;
    await writeFile(temporaryPath, bytes, {
      flag: "wx",
      mode: (info.mode & 0o111) !== 0 ? 0o755 : 0o644,
    });
    await rename(temporaryPath, localPath);
    if (info.modifiedTime) await chmod(localPath, (info.mode & 0o777) || 0o644).catch(() => undefined);
    lastSyncedHash.set(relativePath, hash);
  };

  const flush = async (): Promise<void> => {
    while (pathFlights.size > 0 || localQueue.size > 0) {
      await Promise.allSettled([...pathFlights.values(), ...localQueue.values()]);
    }
  };

  const onLocalEvent = (event: string, filePath: string): void => {
    if (initializing) {
      queuedLocalEvents.push({ event, filePath });
      return;
    }
    const relativePath = normalizeWorkspaceRelativePath(
      relative(localRoot, resolve(filePath)).split(sep).join("/"),
    );
    if (!relativePath || isExcluded(relativePath)) return;
    if (event === "unlinkDir") {
      const task = queuePath(relativePath, async () => {
        const remotePath = toRemotePath(relativePath);
        if (!(await options.sandbox.files.exists(remotePath, { user: "user" }))) return;
        const remoteInfo = await options.sandbox.files.getInfo(remotePath, { user: "user" });
        if (remoteInfo.type !== "dir") {
          options.logger.warn(undefined, "refusing to remove a remote non-directory for a local directory deletion", {
            relativePath,
            remoteType: remoteInfo.type,
          });
          return;
        }
        const remainingEntries = await options.sandbox.files.list(remotePath, { depth: 1, user: "user" });
        if (remainingEntries.length > 0) {
          options.logger.warn(undefined, "preserving remote-only files under a locally removed directory", {
            relativePath,
            remainingEntries: remainingEntries.length,
          });
          return;
        }
        await options.sandbox.files.remove(remotePath, { user: "user" }).catch(() => undefined);
      });
      localQueue.set(relativePath, task);
      void task
        .catch((error: unknown) => {
          options.logger.warn(undefined, "local workspace directory removal did not sync to E2B", {
            relativePath,
            error: error instanceof Error ? error.message : String(error),
          });
        })
        .finally(() => {
          if (localQueue.get(relativePath) === task) localQueue.delete(relativePath);
        });
      return;
    }
    const task = queuePath(relativePath, () => uploadLocalPath(relativePath));
    localQueue.set(relativePath, task);
    void task
      .catch((error: unknown) => {
        options.logger.warn(undefined, "local workspace change did not sync to E2B", {
          relativePath,
          error: error instanceof Error ? error.message : String(error),
        });
      })
      .finally(() => {
        if (localQueue.get(relativePath) === task) localQueue.delete(relativePath);
      });
  };

  const onRemoteEvent = async (event: FilesystemEvent): Promise<void> => {
    if (initializing) {
      queuedRemoteEvents.push(event);
      return;
    }
    const eventPath = event.name.replace(/\\/g, "/");
    let relativePath: string;
    if (eventPath === remoteRoot) return;
    if (eventPath.startsWith(`${remoteRoot}/`)) {
      relativePath = eventPath.slice(remoteRoot.length + 1);
    } else if (eventPath.startsWith("/")) {
      return;
    } else {
      relativePath = eventPath.replace(/^\.\//, "");
    }
    const safeRelativePath = normalizeWorkspaceRelativePath(relativePath);
    if (!safeRelativePath || isExcluded(safeRelativePath)) return;
    try {
      await queuePath(safeRelativePath, () => downloadRemotePath(safeRelativePath, event));
    } catch (error) {
      options.logger.warn(undefined, "remote workspace change did not sync to the host", {
        relativePath: safeRelativePath,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  };

  const reconcileExistingWorkspace = async (): Promise<void> => {
    const localFiles = new Map<string, { hash: string; size: number }>();
    const remoteFiles = new Map<
      string,
      { path: string; type: "file" | "symlink"; size: number; mode: number }
    >();
    const walkLocal = async (directory: string, relativeDirectory: string): Promise<void> => {
      const entries = await readdir(directory, { withFileTypes: true });
      for (const entry of entries) {
        const relativePath = relativeDirectory ? `${relativeDirectory}/${entry.name}` : entry.name;
        if (isExcluded(relativePath) || entry.isSymbolicLink()) continue;
        const localPath = join(directory, entry.name);
        if (entry.isDirectory()) {
          await walkLocal(localPath, relativePath);
        } else if (entry.isFile()) {
          const info = await lstat(localPath);
          if (info.size > MAX_SYNC_FILE_BYTES) continue;
          localFiles.set(relativePath, {
            hash: hashBytes(await readFile(localPath)),
            size: info.size,
          });
        }
      }
    };
    const walkRemote = async (directory: string): Promise<void> => {
      const entries = await options.sandbox.files.list(directory, { depth: 1, user: "user" });
      for (const entry of entries) {
        const entryPath = entry.path.replace(/\\/g, "/");
        if (!entryPath.startsWith(`${remoteRoot}/`)) {
          throw new Error("E2B workspace listing returned a path outside the configured root.");
        }
        const relativePath = normalizeWorkspaceRelativePath(entryPath.slice(remoteRoot.length + 1));
        if (!relativePath || isExcluded(relativePath)) continue;
        if (entry.type === "dir") {
          await walkRemote(entryPath);
        } else if (entry.type === "file" || entry.type === "symlink") {
          remoteFiles.set(relativePath, {
            path: entryPath,
            type: entry.type,
            size: entry.size,
            mode: entry.mode,
          });
        }
      }
    };

    await walkLocal(localRoot, "");
    await walkRemote(remoteRoot);
    const allPaths = new Set([...localFiles.keys(), ...remoteFiles.keys()]);
    for (const relativePath of allPaths) {
      const local = localFiles.get(relativePath);
      const remote = remoteFiles.get(relativePath);
      if (remote?.type === "symlink") {
        options.logger.warn(undefined, "workspace mirror skipped a remote symlink", { relativePath });
        continue;
      }
      if (local && remote?.type === "file") {
        if (local.size > MAX_SYNC_FILE_BYTES || remote.size > MAX_SYNC_FILE_BYTES) continue;
        const remoteBytes = Buffer.from(
          await options.sandbox.files.read(remote.path, { format: "bytes", user: "user" }),
        );
        const remoteHash = hashBytes(remoteBytes);
        if (local.hash === remoteHash) {
          lastSyncedHash.set(relativePath, local.hash);
          continue;
        }
        const localPath = toLocalPath(relativePath);
        if (!(await isSafeLocalPath(localRoot, localPath))) continue;
        const conflictPath = makeConflictPath(localPath);
        await ensureSafeParent(localRoot, conflictPath);
        await writeFile(conflictPath, remoteBytes, {
          flag: "wx",
          mode: (remote.mode & 0o111) !== 0 ? 0o755 : 0o644,
        });
        options.logger.warn(undefined, "workspace divergence preserved during E2B resume reconciliation", {
          relativePath,
          conflictPath: relative(localRoot, conflictPath),
        });
        await queuePath(relativePath, () => uploadLocalPath(relativePath));
        continue;
      }
      if (local && !remote) {
        await queuePath(relativePath, () => uploadLocalPath(relativePath));
      } else if (!local && remote?.type === "file") {
        await queuePath(relativePath, () => downloadRemotePath(relativePath));
      }
    }
    await flush();
  };

  localWatcher = chokidar.watch(localRoot, {
    ignoreInitial: true,
    ignorePermissionErrors: true,
    persistent: true,
    awaitWriteFinish: { stabilityThreshold: 250, pollInterval: 100 },
    ignored: (pathValue: string) => {
      const relativePath = relative(localRoot, resolve(pathValue)).split(sep).join("/");
      return relativePath !== "" && isExcluded(relativePath);
    },
  });
  localWatcher.on("all", onLocalEvent);
  localWatcher.on("error", (error: unknown) => {
    options.logger.warn(undefined, "local workspace watch failed", {
      error: error instanceof Error ? error.message : String(error),
    });
  });
  const localWatcherReady = new Promise<void>((resolveReady, rejectReady) => {
    localWatcher!.once("ready", () => resolveReady());
    localWatcher!.once("error", rejectReady);
  });

  try {
    await localWatcherReady;
  } catch (error) {
    await localWatcher.close().catch(() => undefined);
    stopped = true;
    throw error;
  }

  try {
    remoteWatcher = await options.sandbox.files.watchDir(remoteRoot, onRemoteEvent, {
      recursive: true,
      includeEntry: true,
      timeoutMs: 0,
      user: "user",
      onExit: (error) => {
        if (error && !stopped) {
          options.logger.warn(undefined, "E2B workspace watch stopped", {
            error: error.message,
          });
        }
      },
    });
  } catch (error) {
    options.logger.warn(undefined, "E2B filesystem watch is unavailable; resume reconciliation will still run", {
      error: error instanceof Error ? error.message : String(error),
    });
  }

  try {
    await reconcileExistingWorkspace();
    initializing = false;
    await Promise.all(queuedRemoteEvents.splice(0).map((event) => onRemoteEvent(event)));
    for (const event of queuedLocalEvents.splice(0)) onLocalEvent(event.event, event.filePath);
    await flush();
  } catch (error) {
    await Promise.all([
      localWatcher?.close().catch(() => undefined),
      remoteWatcher?.stop().catch(() => undefined),
    ]);
    await flush();
    stopped = true;
    throw error;
  }

  return {
    flush,
    async stop() {
      if (stopped) return;
      const localStop = localWatcher?.close().catch(() => undefined);
      const remoteStop = remoteWatcher?.stop().catch(() => undefined);
      await Promise.all([localStop, remoteStop]);
      await flush();
      stopped = true;
    },
  };
}

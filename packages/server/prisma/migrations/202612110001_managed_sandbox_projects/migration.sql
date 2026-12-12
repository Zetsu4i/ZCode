CREATE TABLE "ManagedSandboxProject" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "name" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'provisioning',
    "sandboxId" TEXT,
    "projectId" TEXT,
    "workspacePath" TEXT NOT NULL,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL,
    "lastUsedAt" DATETIME
);

CREATE UNIQUE INDEX "ManagedSandboxProject_sandboxId_key"
    ON "ManagedSandboxProject"("sandboxId");
CREATE UNIQUE INDEX "ManagedSandboxProject_workspacePath_key"
    ON "ManagedSandboxProject"("workspacePath");
CREATE INDEX "ManagedSandboxProject_projectId_idx"
    ON "ManagedSandboxProject"("projectId");
CREATE INDEX "ManagedSandboxProject_status_updatedAt_idx"
    ON "ManagedSandboxProject"("status", "updatedAt");

CREATE TABLE "ManagedSandboxBackup" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "projectId" TEXT NOT NULL,
    "format" TEXT NOT NULL DEFAULT 'zip-v1',
    "archive" BLOB NOT NULL,
    "archiveIv" TEXT NOT NULL,
    "archiveTag" TEXT NOT NULL,
    "archiveSha256" TEXT NOT NULL,
    "compressedBytes" INTEGER NOT NULL,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "ManagedSandboxBackup_projectId_fkey"
        FOREIGN KEY ("projectId") REFERENCES "ManagedSandboxProject" ("id")
        ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE INDEX "ManagedSandboxBackup_projectId_createdAt_idx"
    ON "ManagedSandboxBackup"("projectId", "createdAt");

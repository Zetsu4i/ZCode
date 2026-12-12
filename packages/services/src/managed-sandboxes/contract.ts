import type { Event } from "@zcode/rpc";
import { ServiceChannels } from "@zcode/shared";
import { createServiceDescriptor } from "../descriptors.js";

export type ManagedSandboxState = "provisioning" | "running" | "paused" | "restoring" | "failed";

export interface ManagedSandboxSummary {
  id: string;
  name: string;
  workspacePath: string;
  projectId?: string;
  sandboxId?: string;
  state: ManagedSandboxState;
  createdAt: string;
  updatedAt: string;
  lastUsedAt?: string;
  backupCount: number;
}

export interface IManagedSandboxService {
  /** Create or resume the sandbox bound to this Host-authorized workspace. */
  ensureWorkspace(input: {
    workspacePath: string;
    projectId?: string;
    name?: string;
  }): Promise<ManagedSandboxSummary>;
  /** Lists persisted workspaces; no E2B credential or connection token is returned. */
  list(): Promise<ManagedSandboxSummary[]>;
  /** Explicitly restore a previously paused/deleted sandbox by its persisted record ID. */
  restore(input: { id: string }): Promise<ManagedSandboxSummary>;
  /** Save an encrypted workspace backup to Prisma, then pause the E2B sandbox. */
  pause(input: { id: string }): Promise<void>;
  onDidChange: Event<ManagedSandboxSummary>;
}

export const IManagedSandboxService = createServiceDescriptor<IManagedSandboxService>(
  ServiceChannels.ManagedSandboxes,
);

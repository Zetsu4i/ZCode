import { lstat, realpath } from "node:fs/promises";
import { delimiter, isAbsolute, relative, resolve, sep } from "node:path";
import {
  createServerHostServices,
  createTopicResourcePeers,
  getAppConfigDir,
  resolveDefaultZCodeAgentCommand,
} from "@zcode/services/node";
import { IManagedSandboxService, IZCodeSessionService } from "@zcode/services";
import { createManagedSandboxService } from "./managed-sandboxes/e2bSandboxService.js";
import type { ManagedSandboxServiceController } from "./managed-sandboxes/e2bSandboxService.js";
import {
  materializeBundledZCodeBuiltinProviderConfig,
  readBundledZCodeBuiltinProviderConfig,
} from "./bundledZCodeBuiltinProviderConfig.js";
import { createHttpServer, resolveHttpServerId } from "./http.js";

let managedSandboxController: ManagedSandboxServiceController | undefined;

function isPathWithin(parent: string, candidate: string): boolean {
  const rel = relative(resolve(parent), resolve(candidate));
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

async function resolveManagedSandboxRoots(): Promise<string[] | null> {
  if (process.env.ZCODE_MANAGED_E2B_ENABLED?.trim() !== "1") return null;
  if (!process.env.E2B_API_KEY?.trim()) {
    throw new Error("ZCODE_MANAGED_E2B_ENABLED=1 requires E2B_API_KEY.");
  }
  const configured = process.env.ZCODE_MANAGED_E2B_WORKSPACE_ROOTS?.trim();
  const roots = configured
    ? configured.split(delimiter).map((value) => value.trim()).filter(Boolean)
    : [];
  if (roots.length === 0) {
    throw new Error(
      "Managed E2B is enabled but no authorized roots were configured; set ZCODE_MANAGED_E2B_WORKSPACE_ROOTS.",
    );
  }
  const canonicalRoots: string[] = [];
  for (const input of roots) {
    if (!isAbsolute(input)) throw new Error(`Managed E2B workspace root must be absolute: ${input}`);
    const root = await realpath(input);
    if (!(await lstat(root)).isDirectory()) {
      throw new Error(`Managed E2B workspace root is not a directory: ${input}`);
    }
    if (!canonicalRoots.includes(root)) canonicalRoots.push(root);
  }
  return canonicalRoots;
}

async function createManagedSandboxController(
  zcodeBuiltinProviderConfigFilePath: string,
): Promise<{ controller: ManagedSandboxServiceController; roots: string[] } | null> {
  const roots = await resolveManagedSandboxRoots();
  if (!roots) return null;
  const controller = await createManagedSandboxService({ zcodeBuiltinProviderConfigFilePath });
  managedSandboxController = controller;
  controller.setWorkspaceAuthorizer((workspacePath) => roots.some((root) => isPathWithin(root, workspacePath)));
  return { controller, roots };
}

async function main(): Promise<void> {
  const zcodeBuiltinProviderConfigFilePath = await materializeBundledZCodeBuiltinProviderConfig({
    environmentConfigRoot: getAppConfigDir(),
    content: readBundledZCodeBuiltinProviderConfig(),
  });
  const managedSandbox = await createManagedSandboxController(zcodeBuiltinProviderConfigFilePath);
  const port = Number(process.env["PORT"]) || 3030;
  const host = process.env["ZCODE_SERVER_HOST"]?.trim() || process.env["HOST"]?.trim() || undefined;
  const staticRoot = process.env["ZCODE_WEB_STATIC_ROOT"]?.trim() || undefined;
  const authToken = process.env["ZCODE_SERVER_AUTH_TOKEN"]?.trim() || undefined;
  const topicResourcePeers = createTopicResourcePeers();
  const serverId = resolveHttpServerId();
  const { services, workspaceIdentityMapper, migrationFailedPathCount } =
    await createServerHostServices({
      topicResourceRelayChannel: (request) => topicResourcePeers.getChannel(request),
      sourceServerId: serverId,
      zcodeBuiltinProviderConfigFilePath,
      providerProvisioningTargetEnabled: Boolean(authToken),
      ...(managedSandbox
        ? {
            zcodeAgentCommandResolver: async (context) =>
              (await managedSandbox.controller.resolveAgentCommand(context)) ??
              resolveDefaultZCodeAgentCommand(context),
            onManagedSandboxSessionClosed: (params) =>
              managedSandbox.controller.pauseAfterSessionClosed(params),
          }
        : {}),
    });
  if (managedSandbox) {
    const sessionService = services.get(IZCodeSessionService);
    managedSandbox.controller.setWorkspaceIdleAuthorizer(async (params) => {
      const sessions = await sessionService.listSessions({
        workspacePath: params.workspacePath,
        ...(params.workspaceIdentity ? { workspaceIdentity: params.workspaceIdentity } : {}),
        limit: 500,
      });
      return (
        sessions.length < 500 &&
        !sessions.some((session) => session.status === "running" || session.status === "waiting")
      );
    });
    // The sole registry is this Server Host's ServiceCollection. http.ts replaces the service
    // with an explicit denial for replayable /ws clients and exposes it only on capability-backed
    // /ws/host connections.
    services.register(IManagedSandboxService, managedSandbox.controller.service);
  }

  const server = createHttpServer(services, port, {
    serverId,
    workspaceIdentityMapper,
    migrationFailedPathCount,
    virtualProjects: true,
    ...(managedSandbox ? { managedSandboxes: true } : {}),
    topicResourcePeers,
    ...(host ? { host } : {}),
    ...(staticRoot ? { staticRoot, spaFallback: true } : {}),
    ...(authToken ? { authToken, authRequired: true } : {}),
  });
  if (managedSandbox) {
    server.once("close", () => {
      void managedSandbox.controller.close().catch((error: unknown) => {
        console.error("[zcode-server:http] managed sandbox shutdown failed", error);
      });
    });
  }
}

void main().catch(async (error: unknown) => {
  console.error("[zcode-server:http] startup failed", error);
  await managedSandboxController?.close().catch((closeError: unknown) => {
    console.error("[zcode-server:http] managed sandbox cleanup after startup failure failed", closeError);
  });
  process.exitCode = 1;
});

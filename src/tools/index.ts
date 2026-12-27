import { ToolRegistry } from "./registry.js";
import { createBashTool } from "./bash.js";
import { createReadFileTool } from "./read-file.js";
import { createReadFilesTool } from "./read-files.js";
import { createRepoOverviewTool } from "./repo-overview.js";
import { createWriteFileTool } from "./write-file.js";
import { createEditFileTool } from "./edit-file.js";
import { createEditRangeTool } from "./edit-range.js";
import { createApplyPatchTool } from "./apply-patch.js";
import { createListDirTool } from "./list-dir.js";
import { createFindFilesTool } from "./find-files.js";
import { createGrepSearchTool } from "./grep-search.js";
import { createFileOutlineTool } from "./file-outline.js";
import {
  createFindReferencesTool,
  createGoToDefinitionTool,
} from "./ts-symbols.js";
import {
  createFindSymbolTool,
  createOutlineFileTool,
  createReferencesOfTool,
} from "./repo-map.js";
import { createScratchpadTool } from "./scratchpad.js";
import {
  createReadMemoryTool,
  createSearchMemoryTool,
  createWriteMemoryTool,
} from "./memory.js";
import { createUpdateGoalStateTool } from "./goal-state.js";
import { createReadSkillTool } from "./read-skill.js";
import { createSpawnSubagentTool } from "./spawn-subagent.js";
import { createSpawnWorkerTool } from "./spawn-worker.js";
import { createReadUrlTool } from "./read-url.js";
import { createReadImageTool } from "./read-image.js";
// Re-exported below via `export { ... } from`; importing the class here too
// would trip `noUnusedLocals` because only the tools are used in this module.
import {
  createReadProcessOutputTool,
  createStartBackgroundProcessTool,
  createStopBackgroundProcessTool,
} from "./background-process.js";
import type { SkillEntry } from "../core/skill-index.js";

export { ToolRegistry } from "./registry.js";
export { createEditRangeTool } from "./edit-range.js";
export { createFileOutlineTool } from "./file-outline.js";
export {
  createFindReferencesTool,
  createGoToDefinitionTool,
} from "./ts-symbols.js";
export {
  createFindSymbolTool,
  createOutlineFileTool,
  createReferencesOfTool,
} from "./repo-map.js";
export { createSpawnWorkerTool } from "./spawn-worker.js";
export { createReadImageTool } from "./read-image.js";
export {
  BackgroundProcessManager,
  createReadProcessOutputTool,
  createStartBackgroundProcessTool,
  createStopBackgroundProcessTool,
} from "./background-process.js";
export {
  MCP_DEFERRED_THRESHOLD,
  buildDeferredMcpSystemIndex,
  createCallMcpTool,
  createSearchMcpToolsTool,
} from "./mcp-deferred.js";
export type {
  BashApprovalDecision,
  BashApprovalRequest,
  HarnessTool,
  RequestBashApprovalFn,
  ToolContext,
  ToolExecutionResult,
} from "./registry.js";

export interface DefaultRegistryOptions {
  /**
   * Discovered skills exposed through the `read_skill` tool. When empty (the
   * default), `read_skill` is not registered and the tool set is unchanged.
   */
  skills?: readonly SkillEntry[];
}

export function createDefaultRegistry(
  options: DefaultRegistryOptions = {},
): ToolRegistry {
  const registry = new ToolRegistry();
  // Narrow read / search / TS-symbol / edit tools come BEFORE `bash` so models
  // default to dedicated, guarded tools instead of escaping to shell commands.
  registry.register(createRepoOverviewTool());
  registry.register(createReadFileTool());
  registry.register(createReadFilesTool());
  registry.register(createListDirTool());
  registry.register(createFindFilesTool());
  registry.register(createGrepSearchTool());
  registry.register(createFileOutlineTool());
  registry.register(createGoToDefinitionTool());
  registry.register(createFindReferencesTool());
  registry.register(createFindSymbolTool());
  registry.register(createReferencesOfTool());
  registry.register(createOutlineFileTool());
  registry.register(createEditFileTool());
  registry.register(createEditRangeTool());
  registry.register(createApplyPatchTool());
  registry.register(createWriteFileTool());
  registry.register(createReadImageTool());
  registry.register(createReadUrlTool());
  registry.register(createBashTool());
  registry.register(createStartBackgroundProcessTool());
  registry.register(createReadProcessOutputTool());
  registry.register(createStopBackgroundProcessTool());
  registry.register(createScratchpadTool());
  registry.register(createReadMemoryTool());
  registry.register(createSearchMemoryTool());
  registry.register(createWriteMemoryTool());
  registry.register(createUpdateGoalStateTool());
  registry.register(createSpawnSubagentTool());
  registry.register(createSpawnWorkerTool());
  if (options.skills && options.skills.length > 0) {
    registry.register(createReadSkillTool(options.skills));
  }
  return registry;
}

/**
 * Read-only registry handed to investigation subagents. Deliberately excludes
 * `spawn_subagent` (no recursion), every write/edit/patch tool, `bash`, and
 * `update_scratchpad` so the child cannot mutate the workspace or run commands.
 */
export function createReadOnlyRegistry(): ToolRegistry {
  const registry = new ToolRegistry();
  registry.register(createReadFileTool());
  registry.register(createFindFilesTool());
  registry.register(createGrepSearchTool());
  registry.register(createFileOutlineTool());
  registry.register(createGoToDefinitionTool());
  registry.register(createFindReferencesTool());
  registry.register(createFindSymbolTool());
  registry.register(createReferencesOfTool());
  registry.register(createOutlineFileTool());
  registry.register(createListDirTool());
  registry.register(createReadImageTool());
  registry.register(createReadUrlTool());
  registry.register(createReadMemoryTool());
  registry.register(createSearchMemoryTool());
  return registry;
}

/**
 * Registry for the independent verification auditor. Grants read-only code
 * inspection plus `bash` (to actually execute test/build verification commands)
 * while deliberately excluding every file-mutating tool and subagent recursion.
 */
export function createAuditorRegistry(): ToolRegistry {
  const registry = new ToolRegistry();
  registry.register(createRepoOverviewTool());
  registry.register(createReadFileTool());
  registry.register(createReadFilesTool());
  registry.register(createFindFilesTool());
  registry.register(createGrepSearchTool());
  registry.register(createFileOutlineTool());
  registry.register(createGoToDefinitionTool());
  registry.register(createFindReferencesTool());
  registry.register(createFindSymbolTool());
  registry.register(createReferencesOfTool());
  registry.register(createOutlineFileTool());
  registry.register(createListDirTool());
  registry.register(createBashTool());
  return registry;
}

/**
 * Read-only registry for the `/btw` side Q&A loop. Adds the bulk readers and
 * the persistent-memory reader so an interrupt question can actually consult
 * the workspace (and registered /add-dir dirs) without touching the main
 * thread's history: every tool result lands in an ephemeral session only.
 */
export function createSideQaRegistry(): ToolRegistry {
  const registry = new ToolRegistry();
  registry.register(createReadFileTool());
  registry.register(createReadFilesTool());
  registry.register(createFindFilesTool());
  registry.register(createGrepSearchTool());
  registry.register(createFileOutlineTool());
  registry.register(createGoToDefinitionTool());
  registry.register(createFindReferencesTool());
  registry.register(createFindSymbolTool());
  registry.register(createReferencesOfTool());
  registry.register(createOutlineFileTool());
  registry.register(createListDirTool());
  registry.register(createRepoOverviewTool());
  registry.register(createReadMemoryTool());
  registry.register(createReadUrlTool());
  return registry;
}

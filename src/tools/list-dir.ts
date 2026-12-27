import fs from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import type { HarnessTool } from "./registry.js";
import { resolveReadablePathWithRoot } from "./safety/read-paths.js";
import { readBlockedReason } from "./safety/sensitive-paths.js";
import {
  ResponseFormatSchema,
  resolveResponseFormat,
} from "../core/model-profile-variants.js";

const CONCISE_MAX_ENTRIES = 80;

const ListDirInputSchema = z.object({
  path: z.string().trim().min(1).max(1024),
  response_format: ResponseFormatSchema.optional(),
});

type ListDirInput = z.infer<typeof ListDirInputSchema>;

export function createListDirTool(): HarnessTool<ListDirInput> {
  return {
    name: "list_dir",
    description:
      "ディレクトリ直下一覧の既定ツール（ls/dir 等の bash より常にこちら）。再帰検索は find_files を使う。",
    inputSchema: ListDirInputSchema,
    async execute(args, ctx) {
      const { absPath: dir, matchedRoot } = resolveReadablePathWithRoot(
        ctx,
        args.path,
      );
      // Refuse to enumerate sensitive locations (`.git`, `.harness-backups`,
      // `.doppo`) wherever they live — including inside `/add-dir` roots.
      const blocked = readBlockedReason(dir, matchedRoot);
      if (blocked) {
        return { ok: false, output: `ERROR: ${blocked}` };
      }
      const format = resolveResponseFormat(
        args.response_format,
        ctx.defaultResponseFormat,
      );
      const isConcise = format === "concise";
      const entries = await fs.readdir(dir, { withFileTypes: true });
      entries.sort((a, b) => a.name.localeCompare(b.name));
      const lines: string[] = [];
      const shownEntries = isConcise
        ? entries.slice(0, CONCISE_MAX_ENTRIES)
        : entries;

      for (const entry of shownEntries) {
        if (isConcise) {
          const kind = entry.isSymbolicLink()
            ? "link"
            : entry.isDirectory()
              ? "dir"
              : "file";
          lines.push(`${kind} ${entry.name}${entry.isDirectory() ? "/" : ""}`);
          continue;
        }
        const full = path.join(dir, entry.name);
        const stat = entry.isSymbolicLink()
          ? await fs.lstat(full).catch(() => null)
          : await fs.stat(full).catch(() => null);
        const kind = entry.isSymbolicLink()
          ? "link"
          : entry.isDirectory()
            ? "dir "
            : "file";
        const size = String(stat?.size ?? 0).padStart(12, " ");
        lines.push(`${kind} ${size} ${entry.name}`);
      }

      if (isConcise && entries.length > shownEntries.length) {
        lines.push(
          `…(${entries.length - shownEntries.length} 件省略; response_format:"detailed" で全件表示)`,
        );
      }

      return {
        ok: true,
        output: lines.length === 0 ? "(empty)" : lines.join("\n"),
      };
    },
  };
}

/**
 * Hand-mirrored slice of the public `@deepseek-ai/dsh-tools`, `@deepseek-ai/dsh-llm`,
 * `@deepseek-ai/dsh-agent`, and `@deepseek-ai/dsh-session` type surfaces that this
 * plugin depends on.
 *
 * Why this file exists instead of importing those packages directly: as of this
 * writing, `@deepseek-ai/dsh-tools` (and every sibling `@deepseek-ai/dsh-*`
 * package checked — `dsh-llm`, `dsh-agent`, `dsh-session`) depends transitively on
 * `@deepseek-ai/dsh-type-meta`, which 404s on the public npm registry:
 *
 *   GET https://registry.npmjs.org/@deepseek-ai%2Fdsh-type-meta -> 404 Not Found
 *
 * That makes the whole `@deepseek-ai/dsh-*` family uninstallable outside the
 * deepseek-harness monorepo's own workspace right now, so this package cannot add
 * them as real `devDependencies` for local type-checking. At runtime this is not a
 * problem — a plugin loaded inside an actual harness process resolves these
 * packages from the host's already-installed `node_modules`, matching the pattern
 * `@deepseek-ai/dsh-repeat-tool-reminder` (an official guard plugin) uses.
 *
 * Every type below is copied verbatim (only reformatted/trimmed to the fields this
 * plugin reads) from the published `.d.ts` output, not guessed:
 *   - ToolExecution, PostToolDecision, PreToolDecision, ToolGuard, ToolExecutionResult
 *     <- @deepseek-ai/dsh-tools@0.1.0-rc.7, lib/types/index.d.ts
 *   - ContentBlock, TextBlock                <- @deepseek-ai/dsh-llm@0.1.0-rc.7, lib/types/types.d.ts
 *   - UserMessage                            <- @deepseek-ai/dsh-llm@0.1.0-rc.7, lib/types/message.d.ts
 *   - JsonValue                              <- @deepseek-ai/dsh-session@0.1.0-rc.7, lib/types/json.d.ts
 *
 * `@deepseek-ai/dsh-tools`'s compiled `lib/index.js` (line ~2499) confirms tool
 * results are passed through `deepFreeze()` (imported from `@deepseek-ai/dsh-llm`)
 * before `tools/result` fires — content blocks reaching `tools/post-execute` must
 * therefore be treated as immutable. This plugin never mutates a content item in
 * place; see `src/index.ts`.
 *
 * If `@deepseek-ai/dsh-type-meta` becomes installable, replace this file's imports
 * with real ones from `@deepseek-ai/dsh-tools` / `@deepseek-ai/dsh-llm` — every
 * name below matches the real export name so call sites do not need to change.
 */

/** Mirrors `@deepseek-ai/dsh-llm`'s `TextBlock`. */
export interface TextBlock {
  type: 'text'
  text: string
}

/**
 * Mirrors `@deepseek-ai/dsh-llm`'s `ContentBlock` union, narrowed to the variant
 * this plugin inspects (`text`). Other real variants (`reasoning`, `image`,
 * `tool-call`, `tool-result`) pass through this plugin unexamined and untouched,
 * exactly as they would under the real, wider union.
 */
export type ContentBlock = TextBlock | { type: Exclude<string, 'text'>; [key: string]: unknown }

/** Mirrors `@deepseek-ai/dsh-session`'s `JsonValue`. */
export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue }

/**
 * Opaque reference mirroring `@deepseek-ai/dsh-agent`'s `Agent`. This plugin never
 * reads Agent fields directly — only forwards the reference for `String(agent)`
 * audit-log correlation, exactly like the official `dsh-repeat-tool-reminder`
 * guard does with its `WeakMap<Agent, Chain>`.
 */
export type Agent = object

/** Mirrors `@deepseek-ai/dsh-llm`'s `UserMessage`, narrowed to what this plugin would need if it ever attached context. */
export interface UserMessage {
  content: ContentBlock[]
  source: { kind: string; [key: string]: unknown }
}

/**
 * Mirrors `@deepseek-ai/dsh-tools`'s `ToolExecution` (the fields this plugin
 * reads). The real interface also carries `callId`, `rootCallId`, `token`,
 * `parent`, and `signal`; they are omitted here because nothing in this plugin
 * reads them, not because they don't exist.
 */
export interface ToolExecution {
  readonly name: string
  readonly arguments: unknown
  readonly agent?: Agent
}

/** Mirrors `@deepseek-ai/dsh-tools`'s `ToolGuard`. */
export type ToolGuard = (execution: Readonly<ToolExecution>) => string | undefined

/** Mirrors `@deepseek-ai/dsh-tools`'s `PostToolDecision` exactly, including both `accept` variants. */
export type PostToolDecision =
  | { kind: 'accept'; content?: ContentBlock[]; value?: never; additionalContexts?: UserMessage[] }
  | { kind: 'accept'; value: JsonValue; content?: never; additionalContexts?: UserMessage[] }
  | { kind: 'block'; feedback: ContentBlock[]; additionalContexts?: UserMessage[] }

/**
 * Minimal shape of `ctx.tools` this plugin calls. Mirrors
 * `@deepseek-ai/dsh-tools`'s `ToolRuntime.guard`.
 */
export interface ToolRuntimeGuardable {
  guard(guard: ToolGuard): () => void
}

/**
 * @module dsh-agent-sentinel
 * Security, secret-redaction, prompt-injection, and syntax-verification guard
 * plugin for DeepSeek Harness (`dsh-plugin`).
 */

import type { Context } from '@deepseek-ai/cordis'
import { AuditLogger } from './audit-logger.js'
import { CodeVerifier } from './code-verifier.js'
import { CommandGuard } from './command-guard.js'
import { PromptInjectionGuard } from './prompt-injection.js'
import { SecretRedactor } from './secret-redactor.js'
import { SentinelService } from './service.js'
import type { ContentBlock, PostToolDecision, SentinelConfig, ToolExecution, ToolRuntimeGuardable } from './types.js'

export const name = 'sentinel'

export type {
  AuditRecord,
  CommandViolation,
  InjectionThreat,
  PostToolDecision,
  SecretMatch,
  SentinelConfig,
  SyntaxCheckResult,
  ToolExecution,
} from './types.js'
export { AuditLogger } from './audit-logger.js'
export { CodeVerifier } from './code-verifier.js'
export { CommandGuard } from './command-guard.js'
export { PromptInjectionGuard } from './prompt-injection.js'
export { SecretRedactor } from './secret-redactor.js'
export { SentinelService } from './service.js'

declare module '@deepseek-ai/cordis' {
  interface Context {
    sentinel: SentinelService
  }
}

/**
 * `ctx.tools` (added by `@deepseek-ai/dsh-tools` via its own `declare module
 * '@deepseek-ai/cordis'` augmentation) is read through this LOCAL intersection
 * type rather than a second global augmentation here. Re-declaring `tools` on
 * the global `Context` interface from this package would collide with dsh-tools'
 * own (non-optional, differently-typed) declaration the moment both are
 * type-checked together inside a real host app — exactly the environment this
 * plugin runs in. An intersection used only at the call site can never conflict.
 */
type ContextWithTools = Context & { tools?: ToolRuntimeGuardable }

/**
 * Validates and normalizes configuration options.
 */
export function validateConfig(raw: Partial<SentinelConfig> = {}): Required<SentinelConfig> {
  return {
    redactSecrets: raw.redactSecrets ?? true,
    customSecretPatterns: raw.customSecretPatterns ?? [],
    blockDangerousCommands: raw.blockDangerousCommands ?? true,
    customCommandRules: raw.customCommandRules ?? [],
    detectPromptInjections: raw.detectPromptInjections ?? true,
    verifyCodeSyntax: raw.verifyCodeSyntax ?? true,
    auditLogPath: raw.auditLogPath ?? '.sentinel-audit.jsonl',
    strictMode: raw.strictMode ?? false,
    maxAuditHistory: raw.maxAuditHistory ?? 500,
  }
}

const SHELL_TOOL_NAMES = new Set(['bash', 'shell', 'execute_command', 'run_command'])

function extractCommand(args: unknown): string {
  if (!args || typeof args !== 'object') return ''
  const record = args as Record<string, unknown>
  const candidate = record.command ?? record.cmd ?? record.script ?? record.CommandLine
  return typeof candidate === 'string' ? candidate : ''
}

function extractWriteTarget(args: unknown): { filepath: string; content: string } {
  if (!args || typeof args !== 'object') return { filepath: '', content: '' }
  const record = args as Record<string, unknown>
  const filepath = record.path ?? record.filepath ?? record.TargetFile ?? record.file
  const content = record.content ?? record.code ?? record.CodeContent
  return {
    filepath: typeof filepath === 'string' ? filepath : '',
    content: typeof content === 'string' ? content : '',
  }
}

/**
 * Redacts secrets in a content array without mutating any existing block.
 * Tool results reaching `tools/post-execute` are deep-frozen by the registry
 * before this listener runs (`@deepseek-ai/dsh-tools`'s compiled source calls
 * `deepFreeze()` on the durable result projection) — assigning into an
 * existing block would throw `TypeError: Cannot assign to read only property`
 * the first time a real deployment actually hit a secret. This always
 * allocates a fresh block for any item it changes and leaves everything else
 * (including blocks it doesn't understand, e.g. `image`/`tool-call`) as the
 * same reference.
 */
function redactContent(
  content: ContentBlock[],
  redactor: SecretRedactor,
): { content: ContentBlock[]; matchedTypes: string[] } {
  const matchedTypes: string[] = []
  const next = content.map((item) => {
    if (item.type !== 'text' || typeof (item as { text?: unknown }).text !== 'string') return item
    const { redactedText, matches } = redactor.redact((item as { text: string }).text)
    if (matches.length === 0) return item
    matchedTypes.push(...matches.map((m) => m.type))
    return { ...item, text: redactedText }
  })
  return { content: next, matchedTypes }
}

/** Scans a content array for prompt-injection threats without mutating any existing block. */
function scanContentForInjection(
  content: ContentBlock[],
  guard: PromptInjectionGuard,
): { content: ContentBlock[]; anyInjected: boolean; threatNames: string[] } {
  const threatNames: string[] = []
  let anyInjected = false
  const next = content.map((item) => {
    if (item.type !== 'text' || typeof (item as { text?: unknown }).text !== 'string') return item
    const { isInjected, threats, sanitizedText } = guard.scanContent((item as { text: string }).text)
    if (!isInjected) return item
    anyInjected = true
    threatNames.push(...threats.map((t) => t.patternName))
    return { ...item, text: sanitizedText }
  })
  return { content: next, anyInjected, threatNames }
}

/**
 * Main Cordis plugin entrypoint.
 * Mounts security guards, secret redactor, prompt injection scanner, and AST
 * verifier into the Cordis context.
 */
export function apply(ctx: Context, rawConfig: Partial<SentinelConfig> = {}): void {
  const config = validateConfig(rawConfig)

  const secretRedactor = new SecretRedactor(config.customSecretPatterns)
  const commandGuard = new CommandGuard(config.customCommandRules)
  const promptInjectionGuard = new PromptInjectionGuard()
  const codeVerifier = new CodeVerifier()
  const auditLogger = new AuditLogger(config.auditLogPath, config.maxAuditHistory)

  const sentinelService = new SentinelService(secretRedactor, commandGuard, promptInjectionGuard, auditLogger, config)

  ctx.set('sentinel', sentinelService)

  // 1. Monotonic execution guard: veto dangerous shell commands before dispatch.
  // `ctx.tools.guard()` is a real `@deepseek-ai/dsh-tools` API (ToolRuntime.guard).
  const toolsCtx = (ctx as ContextWithTools).tools
  if (config.blockDangerousCommands && toolsCtx) {
    toolsCtx.guard((exec: ToolExecution) => {
      if (!SHELL_TOOL_NAMES.has(exec.name)) return undefined
      const cmd = extractCommand(exec.arguments)
      if (!cmd) return undefined

      const violation = commandGuard.evaluateCommand(cmd)
      if (!violation) return undefined

      auditLogger
        .logEvent(
          'command_blocked',
          violation.severity,
          { command: violation.command, ruleId: violation.ruleId, reason: violation.reason },
          exec.agent ? String(exec.agent) : undefined,
        )
        .catch(() => {})

      return `[SENTINEL SECURITY VETO] Command execution blocked by security policy: ${violation.reason} (Rule: ${violation.ruleId}). ` +
        'This is a pattern-based advisory guard, not a sandbox — do not rely on it as the only protection against destructive commands.'
    })
  }

  // 2. Post-execution waterfall: secret redaction, prompt-injection scanning, syntax verification.
  // ctx.events.on() (the real base-Context service `ctx.on` is mixed from,
  // per @deepseek-ai/cordis's own docs) has a loosely-typed public overload
  // accepting an arbitrary event name — used here instead of the strictly
  // generic `ctx.on<K extends keyof Events>` mixin, since this package cannot
  // import `@deepseek-ai/dsh-tools`'s `declare module { interface Events {...} }`
  // augmentation that types 'tools/post-execute' (see ./vendor/dsh-tools-types.ts).
  ctx.events.on('tools/post-execute', async (exec: ToolExecution, _result: unknown, next: () => Promise<PostToolDecision>): Promise<PostToolDecision> => {
    const downstream = await next()

    if (downstream.kind === 'block') return downstream

    // The 'accept' variant with a bare `value` (no `content`) carries no
    // model-facing text this plugin can inspect without unsafely
    // reconstructing `value`/`content` on the framework's behalf — post-policy
    // may replace content OR value, never both, and only the framework can
    // safely revalidate a replacement `value`. Flag it via the audit log
    // instead of silently doing nothing OR pretending to have scanned it.
    if (downstream.value !== undefined) {
      auditLogger
        .logEvent(
          'value_result_not_scanned',
          'low',
          { toolName: exec.name, reason: 'PostToolDecision carried `value`, not `content`; dsh-agent-sentinel only scans content blocks' },
          exec.agent ? String(exec.agent) : undefined,
        )
        .catch(() => {})
      return downstream
    }

    let content = downstream.content

    // A. Secret & credential redaction on tool output.
    if (config.redactSecrets && content) {
      const { content: redacted, matchedTypes } = redactContent(content, secretRedactor)
      if (matchedTypes.length > 0) {
        content = redacted
        auditLogger
          .logEvent('secret_redacted', 'high', { toolName: exec.name, redactedSecrets: matchedTypes }, exec.agent ? String(exec.agent) : undefined)
          .catch(() => {})
      }
    }

    // B. Indirect prompt-injection scanning on file reads & web fetches.
    if (config.detectPromptInjections && content && (exec.name.includes('read') || exec.name.includes('fetch') || exec.name.includes('fs'))) {
      const { content: scanned, anyInjected, threatNames } = scanContentForInjection(content, promptInjectionGuard)
      if (anyInjected) {
        content = scanned
        auditLogger
          .logEvent('prompt_injection_flagged', 'high', { toolName: exec.name, threats: threatNames }, exec.agent ? String(exec.agent) : undefined)
          .catch(() => {})
      }
    }

    // C. Syntax verification on file writes.
    if (config.verifyCodeSyntax && (exec.name.includes('write') || exec.name.includes('edit') || exec.name.includes('create'))) {
      const { filepath, content: writtenCode } = extractWriteTarget(exec.arguments)
      if (filepath && writtenCode) {
        const check = await codeVerifier.verifySyntax(filepath, writtenCode)
        if (!check.valid) {
          auditLogger
            .logEvent(
              'syntax_error_detected',
              config.strictMode ? 'high' : 'medium',
              { filepath, language: check.language, error: check.error, line: check.line },
              exec.agent ? String(exec.agent) : undefined,
            )
            .catch(() => {})

          if (config.strictMode) {
            return {
              kind: 'block',
              feedback: [
                {
                  type: 'text',
                  text: `[SENTINEL SYNTAX ERROR] Strict mode enabled. File modification introduced a syntax error in ${filepath}: ${check.error}`,
                },
              ],
            }
          }
        }
      }
    }

    return content && content !== downstream.content ? { ...downstream, content } : downstream
  })
}

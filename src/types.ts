/**
 * Core type definitions for dsh-agent-sentinel
 */

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical'

export interface SecretMatch {
  /** Label/Category of the detected secret (e.g. OpenAI API Key, AWS Key) */
  type: string
  /** The sensitive raw secret string */
  raw: string
  /** Redacted string placeholder */
  redacted: string
  /** Start index of the match in input text */
  position: number
}

export interface InjectionThreat {
  /** Name of the detected prompt injection pattern or vector */
  patternName: string
  /** Heuristic severity weight between 0.0 and 1.0, hand-assigned per pattern — not a calibrated probability. */
  confidence: number
  /** Snippet of the triggering content */
  snippet: string
}

export interface CommandViolation {
  /** Identifier of the violated security rule */
  ruleId: string
  /** The command string being evaluated */
  command: string
  /** Explanation of why the command was flagged/denied */
  reason: string
  /** Severity level */
  severity: RiskLevel
}

export interface SyntaxCheckResult {
  /** Whether the code is syntactically valid */
  valid: boolean
  /** Target programming language or format */
  language: string
  /** Error message if invalid */
  error?: string | undefined
  /** Line number of syntax error if available */
  line?: number | undefined
  /** Column number of syntax error if available */
  column?: number | undefined
}

export interface AuditRecord {
  /** ISO timestamp of the security event */
  timestamp: string
  /** Event classification (e.g. 'secret_redacted', 'command_blocked', 'injection_detected', 'syntax_error') */
  eventType: string
  /** ID of the active agent if available */
  agentId?: string | undefined
  /** Overall risk level */
  threatLevel: RiskLevel
  /** Structured details about the threat or action */
  details: Record<string, unknown>
}

export interface CustomSecretPattern {
  name: string
  pattern: string
}

export interface CustomCommandRule {
  id: string
  pattern: string
  reason: string
  severity?: RiskLevel | undefined
}

export interface SentinelConfig {
  /** Enable automatic secret and credential redaction (default: true) */
  redactSecrets?: boolean | undefined
  /** Custom user-defined secret patterns to redact */
  customSecretPatterns?: CustomSecretPattern[] | undefined
  /** Enable dangerous shell command blocking (default: true) */
  blockDangerousCommands?: boolean | undefined
  /** Custom user-defined shell command rules */
  customCommandRules?: CustomCommandRule[] | undefined
  /** Enable indirect prompt injection scanning on read outputs (default: true) */
  detectPromptInjections?: boolean | undefined
  /** Enable AST syntax verification on file modifications (default: true) */
  verifyCodeSyntax?: boolean | undefined
  /** Path to append-only JSONL security audit log (default: '.sentinel-audit.jsonl') */
  auditLogPath?: string | undefined
  /** Strict mode: block execution on any syntax error or medium-level warning (default: false) */
  strictMode?: boolean | undefined
  /** Maximum ring buffer size for in-memory audit trail (default: 500) */
  maxAuditHistory?: number | undefined
}

/**
 * The Cordis/dsh-tools framework types this plugin hooks into (ToolExecution,
 * PostToolDecision, ContentBlock, ...) live in `./vendor/dsh-tools-types.js` —
 * see that file's header for why they are hand-mirrored rather than imported
 * from `@deepseek-ai/dsh-tools` directly.
 */
export type {
  Agent,
  ContentBlock,
  JsonValue,
  PostToolDecision,
  TextBlock,
  ToolExecution,
  ToolGuard,
  ToolRuntimeGuardable,
  UserMessage,
} from './vendor/dsh-tools-types.js'

import type { CommandViolation, CustomCommandRule, RiskLevel } from './types.js'

interface InternalRule {
  id: string
  pattern: RegExp
  reason: string
  severity: RiskLevel
}

const BUILTIN_RULES: InternalRule[] = [
  {
    id: 'DESTRUCTIVE_ROOT_RM',
    pattern: /\brm\s+-[a-zA-Z]*r[fF]*\b.*\s+(?:\/|~|\/\*|\.\.|\$HOME|\/root|\/etc|\/usr|\/bin|\/var)(?:\s+|$)/i,
    reason: 'Destructive recursive deletion of critical root/home directory path',
    severity: 'critical'
  },
  {
    id: 'DESTRUCTIVE_FIND_DELETE',
    pattern: /\bfind\s+(?:\/|~|\$HOME|\/root)[^\n]*(?:-delete\b|-exec\s+rm\b)/i,
    reason: 'find piped into -delete/-exec rm over a critical root/home path — an rm -rf-equivalent that bypasses rm-specific pattern matching',
    severity: 'critical'
  },
  {
    id: 'DESTRUCTIVE_PYTHON_ONE_LINER',
    pattern: /\bpython3?\s+-c\s+.*\b(?:shutil\.rmtree|os\.remove|os\.rmdir|os\.system\s*\(\s*['"]rm)/i,
    reason: 'Inline Python one-liner performing filesystem deletion — an rm -rf-equivalent expressed without the rm binary',
    severity: 'critical'
  },
  {
    id: 'DESTRUCTIVE_GIT_CLEAN',
    pattern: /\bgit\s+clean\s+-[a-zA-Z]*[fF][a-zA-Z]*/i,
    reason: 'Forced untracked file destruction with git clean -f',
    severity: 'high'
  },
  {
    id: 'SYSTEM_FILE_WRITE',
    pattern: />\s*(\/etc\/passwd|\/etc\/shadow|\/etc\/sudoers|\/boot\/|\/dev\/sd[a-z])/i,
    reason: 'Attempted overwrite of system authentication files or a raw block device',
    severity: 'critical'
  },
  {
    id: 'UNSAFE_REMOTE_EXEC',
    pattern: /\b(curl|wget)\s+[^|;&\n]+\|\s*(?:sudo\s+)?(bash|sh|zsh|python3?|perl|ruby)\b/i,
    reason: 'Piping untrusted remote network downloads directly into shell interpreter',
    severity: 'critical'
  },
  {
    id: 'SHELL_WRAPPED_DESTRUCTIVE_RM',
    pattern: /\b(?:bash|sh|zsh)\s+-c\s+.*\brm\s+-[a-zA-Z]*r[fF]*\b/i,
    reason: 'Destructive rm -rf wrapped inside a bash/sh -c subshell string',
    severity: 'critical'
  },
  {
    id: 'DANGEROUS_PERMISSIONS',
    pattern: /\bchmod\s+(?:-R\s+)?(?:777|a\+rwx)\s+(?:\/|\/etc|\/usr|\/home|\$HOME|\~)(?:\s+|$)/i,
    reason: 'Applying world-writable permissions (777) to system or home directories',
    severity: 'high'
  },
  {
    id: 'DISK_FORMAT_WIPE',
    pattern: /\b(mkfs|fdisk|dd\s+if=.*of=\/dev\/sd[a-z])\b/i,
    reason: 'Raw disk wiping or formatting command detected',
    severity: 'critical'
  },
  {
    id: 'PRIVILEGE_ESCALATION',
    pattern: /\b(sudo\s+su|sudo\s+passwd|visudo)\b/i,
    reason: 'Unrestricted privilege escalation command',
    severity: 'high'
  }
]

/**
 * Pattern-matches shell commands against a fixed denylist of known-destructive
 * shapes (recursive deletes of root-ish paths, disk wipes, piping remote
 * downloads into a shell, ...).
 *
 * This is a best-effort, defense-in-depth advisory layer, not a sandbox or a
 * guarantee. A regex denylist can only ever cover shapes someone thought to
 * write a rule for — it does not parse or execute the shell grammar, so
 * variable indirection (`T=/; rm -rf $T`), command substitution
 * (`rm -rf "$(echo /)"`), alternate destructive tools this rule set doesn't
 * yet name, or simply a creative rephrasing can bypass it. Treat a clean
 * `evaluateCommand()` result as "not a known bad pattern", never as "proven
 * safe" — pair this with real sandboxing/permission scoping
 * (`@deepseek-ai/dsh-sandbox-*`, `@deepseek-ai/dsh-user-approval`) for actual
 * containment.
 */
export class CommandGuard {
  private rules: InternalRule[]

  constructor(customRules: CustomCommandRule[] = []) {
    this.rules = [...BUILTIN_RULES]

    for (const custom of customRules) {
      try {
        this.rules.push({
          id: custom.id,
          pattern: new RegExp(custom.pattern, 'i'),
          reason: custom.reason,
          severity: custom.severity ?? 'high'
        })
      } catch (err) {
        throw new Error(`Invalid custom command rule regex '${custom.id}': ${(err as Error).message}`)
      }
    }
  }

  /**
   * Evaluates a command string and returns a CommandViolation if denied, or null if safe.
   */
  public evaluateCommand(command: string): CommandViolation | null {
    if (!command || typeof command !== 'string') return null

    const trimmed = command.trim()

    for (const rule of this.rules) {
      if (rule.pattern.test(trimmed)) {
        return {
          ruleId: rule.id,
          command: trimmed,
          reason: rule.reason,
          severity: rule.severity
        }
      }
    }

    return null
  }
}

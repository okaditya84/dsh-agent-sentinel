import type { AuditLogger } from './audit-logger.js'
import type { CommandGuard } from './command-guard.js'
import type { PromptInjectionGuard } from './prompt-injection.js'
import type { SecretRedactor } from './secret-redactor.js'
import type { AuditRecord, CommandViolation, InjectionThreat, SecretMatch, SentinelConfig } from './types.js'

export class SentinelService {
  private secretRedactor: SecretRedactor
  private commandGuard: CommandGuard
  private promptInjectionGuard: PromptInjectionGuard
  private auditLogger: AuditLogger
  private config: SentinelConfig

  constructor(
    secretRedactor: SecretRedactor,
    commandGuard: CommandGuard,
    promptInjectionGuard: PromptInjectionGuard,
    auditLogger: AuditLogger,
    config: SentinelConfig
  ) {
    this.secretRedactor = secretRedactor
    this.commandGuard = commandGuard
    this.promptInjectionGuard = promptInjectionGuard
    this.auditLogger = auditLogger
    this.config = config
  }

  /**
   * Returns current active configuration.
   */
  public getConfig(): SentinelConfig {
    return { ...this.config }
  }

  /**
   * Scans text for secrets and returns redacted text.
   */
  public redactSecrets(text: string): { redactedText: string; matches: SecretMatch[] } {
    return this.secretRedactor.redact(text)
  }

  /**
   * Evaluates a command for safety violations.
   */
  public evaluateCommand(command: string): CommandViolation | null {
    return this.commandGuard.evaluateCommand(command)
  }

  /**
   * Scans text for indirect prompt injection vectors.
   */
  public scanPromptInjection(text: string): { isInjected: boolean; threats: InjectionThreat[]; sanitizedText: string } {
    return this.promptInjectionGuard.scanContent(text)
  }

  /**
   * Returns recent security audit records.
   */
  public getAuditTrail(limit: number = 50): AuditRecord[] {
    return this.auditLogger.getHistory(limit)
  }

  /**
   * Returns threat summary.
   */
  public getThreatSummary(): { totalEvents: number; criticalCount: number; highCount: number; mediumCount: number; lowCount: number } {
    return this.auditLogger.getThreatSummary()
  }
}

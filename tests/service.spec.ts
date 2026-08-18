import { describe, expect, it } from 'vitest'
import { AuditLogger } from '../src/audit-logger.js'
import { CommandGuard } from '../src/command-guard.js'
import { PromptInjectionGuard } from '../src/prompt-injection.js'
import { SecretRedactor } from '../src/secret-redactor.js'
import { SentinelService } from '../src/service.js'

describe('SentinelService', () => {
  const redactor = new SecretRedactor()
  const guard = new CommandGuard()
  const injection = new PromptInjectionGuard()
  const logger = new AuditLogger('tests/service-test-audit.jsonl')

  const service = new SentinelService(
    redactor,
    guard,
    injection,
    logger,
    { redactSecrets: true, auditLogPath: 'tests/service-test-audit.jsonl' }
  )

  it('exposes configuration', () => {
    expect(service.getConfig().redactSecrets).toBe(true)
  })

  it('redacts secrets via service method', () => {
    const res = service.redactSecrets('Key: sk-proj-TESTFIXTUREnotarealkeyDONOTUSExxxxxxxxxxxxxxxxxxxxxx')
    expect(res.matches.length).toBeGreaterThan(0)
  })

  it('evaluates commands via service method', () => {
    const res = service.evaluateCommand('rm -rf /')
    expect(res).not.toBeNull()
    expect(res?.ruleId).toBe('DESTRUCTIVE_ROOT_RM')
  })

  it('scans prompt injection via service method', () => {
    const res = service.scanPromptInjection('SYSTEM PROMPT OVERRIDE')
    expect(res.isInjected).toBe(true)
  })

  it('returns audit trail and threat summary via service', async () => {
    await logger.logEvent('test_event', 'critical', { foo: 'bar' })
    const trail = service.getAuditTrail()
    expect(trail.length).toBeGreaterThan(0)

    const summary = service.getThreatSummary()
    expect(summary.criticalCount).toBeGreaterThan(0)
  })
})

import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { AuditLogger } from '../src/audit-logger.js'

describe('AuditLogger', () => {
  const tmpFile = path.join(process.cwd(), 'tests', 'test-audit.jsonl')
  const logger = new AuditLogger(tmpFile, 10)

  afterEach(async () => {
    logger.clearBuffer()
    try {
      await fs.unlink(tmpFile)
    } catch {}
  })

  it('records events in ring buffer and calculates summary', async () => {
    await logger.logEvent('secret_redacted', 'high', { key: 'sk-123' })
    await logger.logEvent('command_blocked', 'critical', { cmd: 'rm -rf /' })

    const history = logger.getHistory()
    expect(history.length).toBe(2)

    const summary = logger.getThreatSummary()
    expect(summary.totalEvents).toBe(2)
    expect(summary.criticalCount).toBe(1)
    expect(summary.highCount).toBe(1)
  })

  it('persists events to JSONL file', async () => {
    await logger.logEvent('test_event', 'low', { foo: 'bar' })

    const content = await fs.readFile(tmpFile, 'utf8')
    expect(content).toContain('test_event')
    expect(content).toContain('foo')
  })
})

import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import type { AuditRecord, RiskLevel } from './types.js'

export class AuditLogger {
  private logPath: string
  private ringBuffer: AuditRecord[] = []
  private maxHistory: number

  constructor(logPath: string = '.sentinel-audit.jsonl', maxHistory: number = 500) {
    this.logPath = logPath
    this.maxHistory = maxHistory
  }

  /**
   * Records a security event to in-memory buffer and appends to JSONL file.
   */
  public async logEvent(
    eventType: string,
    threatLevel: RiskLevel,
    details: Record<string, unknown>,
    agentId?: string | undefined
  ): Promise<AuditRecord> {
    const record: AuditRecord = {
      timestamp: new Date().toISOString(),
      eventType,
      threatLevel,
      details
    }
    if (agentId !== undefined) {
      record.agentId = agentId
    }

    // Append to in-memory ring buffer
    this.ringBuffer.push(record)
    if (this.ringBuffer.length > this.maxHistory) {
      this.ringBuffer.shift()
    }

    // Persist to audit file asynchronously
    try {
      const line = `${JSON.stringify(record)}\n`
      const dir = path.dirname(this.logPath)
      if (dir && dir !== '.') {
        await fs.mkdir(dir, { recursive: true })
      }
      await fs.appendFile(this.logPath, line, 'utf8')
    } catch {
      // Ignore file writing errors silently to prevent agent loop interruption
    }

    return record
  }

  /**
   * Returns recent in-memory audit records.
   */
  public getHistory(limit: number = 50): AuditRecord[] {
    return this.ringBuffer.slice(-limit)
  }

  /**
   * Returns a threat summary rollup.
   */
  public getThreatSummary(): { totalEvents: number; criticalCount: number; highCount: number; mediumCount: number; lowCount: number } {
    let criticalCount = 0
    let highCount = 0
    let mediumCount = 0
    let lowCount = 0

    for (const record of this.ringBuffer) {
      switch (record.threatLevel) {
        case 'critical':
          criticalCount++
          break
        case 'high':
          highCount++
          break
        case 'medium':
          mediumCount++
          break
        case 'low':
          lowCount++
          break
      }
    }

    return {
      totalEvents: this.ringBuffer.length,
      criticalCount,
      highCount,
      mediumCount,
      lowCount
    }
  }

  /**
   * Clears the in-memory buffer (useful for testing).
   */
  public clearBuffer(): void {
    this.ringBuffer = []
  }
}

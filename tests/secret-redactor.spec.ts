import { describe, expect, it } from 'vitest'
import { calculateShannonEntropy, SecretRedactor } from '../src/secret-redactor.js'

describe('SecretRedactor', () => {
  const redactor = new SecretRedactor()

  it('calculates Shannon entropy correctly', () => {
    expect(calculateShannonEntropy('AAAAAA')).toBe(0)
    expect(calculateShannonEntropy('ABCDEF')).toBeGreaterThan(2.5)
  })

  it('redacts OpenAI API Keys', () => {
    const text = 'Here is my OpenAI key: sk-proj-TESTFIXTUREnotarealkeyDONOTUSExxxxxxxxxxxxxxxxxxxxxx'
    const res = redactor.redact(text)
    expect(res.matches.length).toBeGreaterThan(0)
    expect(res.redactedText).toContain('[REDACTED_SECRET:OPENAI_API_KEY]')
    expect(res.redactedText).not.toContain('sk-proj-')
  })

  it('redacts DeepSeek API Keys', () => {
    const text = 'Here is my DeepSeek key: dsh-abcdef1234567890abcdef1234567890'
    const res = redactor.redact(text)
    expect(res.matches.length).toBeGreaterThan(0)
    expect(res.redactedText).toContain('[REDACTED_SECRET:DEEPSEEK_API_KEY]')
  })

  it('redacts GitHub Personal Access Tokens', () => {
    const text = 'Token: ghp_1234567890abcdefghijklmnopqrstuvwxyz'
    const res = redactor.redact(text)
    expect(res.matches.length).toBeGreaterThanOrEqual(1)
    expect(res.redactedText).toContain('[REDACTED_SECRET:GITHUB_PERSONAL_ACCESS_TOKEN]')
  })

  it('redacts AWS Access Keys and Secrets', () => {
    const text = 'AWS_KEY=AKIAIOSFODNN7EXAMPLE\naws_secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
    const res = redactor.redact(text)
    expect(res.matches.length).toBeGreaterThanOrEqual(1)
    expect(res.redactedText).toContain('[REDACTED_SECRET:AWS_ACCESS_KEY_ID]')
  })

  it('redacts Private Keys', () => {
    const text = `
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Z3v...
-----END RSA PRIVATE KEY-----
`
    const res = redactor.redact(text)
    expect(res.matches.length).toBe(1)
    expect(res.redactedText).toContain('[REDACTED_SECRET:RSA/EC/DSA_PRIVATE_KEY]')
  })

  it('supports custom secret patterns', () => {
    const customRedactor = new SecretRedactor([
      { name: 'Custom Internal Token', pattern: 'MY_CORP_TOKEN_[0-9A-Z]{16}' }
    ])
    const text = 'Access key: MY_CORP_TOKEN_1234567890ABCDEF'
    const res = customRedactor.redact(text)
    expect(res.matches.length).toBeGreaterThanOrEqual(1)
    expect(res.redactedText).toContain('[REDACTED_SECRET:CUSTOM_INTERNAL_TOKEN]')
  })

  it('handles invalid custom secret pattern gracefully', () => {
    expect(() => new SecretRedactor([{ name: 'Bad Regex', pattern: '[' }])).toThrow()
  })

  /**
   * Regression guard for a real bug found during audit: the original
   * implementation used `String.prototype.replace()` (first occurrence only)
   * to splice the redaction into `result`, so a secret printed twice in the
   * same text had only its first occurrence redacted — the second leaked
   * through unredacted.
   */
  it('redacts every occurrence of a secret that appears more than once', () => {
    const key = 'sk-proj-TESTFIXTUREnotarealkeyDONOTUSExxxxxxxxxxxxxxxxxxxxxx'
    const text = `First mention: ${key}\nRepeated later in the log: ${key}`
    const res = redactor.redact(text)
    expect(res.redactedText).not.toContain(key)
    expect((res.redactedText.match(/\[REDACTED_SECRET:OPENAI_API_KEY\]/g) ?? []).length).toBe(2)
  })
})

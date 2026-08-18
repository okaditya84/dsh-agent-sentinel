import type { CustomSecretPattern, SecretMatch } from './types.js'

/**
 * Built-in high-precision regex patterns for API keys, credentials, and tokens.
 */
const BUILTIN_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: 'OpenAI API Key', regex: /\bsk-(?:proj-|admin-|svcacct-)?[a-zA-Z0-9_-]{20,}\b/g },
  { name: 'DeepSeek API Key', regex: /\bdsh-[a-zA-Z0-9_-]{20,64}\b/g },
  { name: 'GitHub Personal Access Token', regex: /\bgh[pousr]_[a-zA-Z0-9]{36,255}\b|\bgithub_pat_[a-zA-Z0-9_]{82}\b/g },
  { name: 'AWS Access Key ID', regex: /\b(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g },
  { name: 'AWS Secret Access Key', regex: /(?:aws_secret_access_key|aws_access_key|secret_key)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/gi },
  { name: 'RSA/EC/DSA Private Key', regex: /-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|SSH2)\s+PRIVATE\s+KEY-----[\s\S]+?-----END\s+(?:RSA|EC|DSA|OPENSSH|SSH2)\s+PRIVATE\s+KEY-----/g },
  { name: 'JWT Bearer Token', regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { name: 'Database Credentials Connection String', regex: /\b(?:mongodb\+srv|postgres|postgresql|mysql|redis):\/\/[a-zA-Z0-9._-]+:([^@\s]+)@[a-zA-Z0-9._-]+(?::\d+)?\/[a-zA-Z0-9._-]+\b/g },
  { name: 'Slack Bot Token', regex: /\bxoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}\b/g },
  { name: 'Stripe Secret Key', regex: /\bsk_(?:test|live)_[0-9a-zA-Z]{24,99}\b/g },
  { name: 'Anthropic API Key', regex: /\bsk-ant-api03-[a-zA-Z0-9_-]{80,100}\b/g },
]

/**
 * Calculates Shannon entropy of a string to detect high-entropy random keys.
 */
export function calculateShannonEntropy(str: string): number {
  if (!str || str.length === 0) return 0
  const frequency: Record<string, number> = {}
  for (let i = 0; i < str.length; i++) {
    const char = str[i]
    frequency[char] = (frequency[char] || 0) + 1
  }

  let entropy = 0
  for (const count of Object.values(frequency)) {
    const p = count / str.length
    entropy -= p * Math.log2(p)
  }

  return entropy
}

export class SecretRedactor {
  private patterns: Array<{ name: string; regex: RegExp }>

  constructor(customPatterns: CustomSecretPattern[] = []) {
    this.patterns = [...BUILTIN_PATTERNS]

    for (const custom of customPatterns) {
      try {
        this.patterns.push({
          name: custom.name,
          regex: new RegExp(custom.pattern, 'g')
        })
      } catch (err) {
        throw new Error(`Invalid custom secret pattern regex for '${custom.name}': ${(err as Error).message}`)
      }
    }
  }

  /**
   * Scans and redacts text, returning redacted text and list of matches.
   */
  public redact(text: string): { redactedText: string; matches: SecretMatch[] } {
    if (!text || typeof text !== 'string') {
      return { redactedText: text, matches: [] }
    }

    const matches: SecretMatch[] = []
    let result = text
    const matchedPositions = new Set<number>()

    // 1. Scan defined regex patterns
    for (const { name, regex } of this.patterns) {
      regex.lastIndex = 0
      let match: RegExpExecArray | null

      while ((match = regex.exec(text)) !== null) {
        const matchedStr = match[0]
        const secretVal = match[1] ?? matchedStr

        if (matchedPositions.has(match.index)) continue
        matchedPositions.add(match.index)

        const redacted = `[REDACTED_SECRET:${name.toUpperCase().replace(/\s+/g, '_')}]`
        matches.push({
          type: name,
          raw: secretVal,
          redacted,
          position: match.index
        })

        // replaceAll (not replace): the same secret literal can legitimately
        // appear more than once in the text (e.g. printed twice in a log), and
        // every occurrence must be redacted, not just the first.
        result = result.replaceAll(matchedStr, matchedStr.replace(secretVal, redacted))
      }
    }

    // 2. High-entropy token scan for assignment lines (e.g. SECRET_KEY = "x79aB...")
    const assignmentRegex = /(?:SECRET|PASSWORD|PASS|TOKEN|CREDENTIAL|AUTH|KEY)\s*[:=]\s*['"]?([a-zA-Z0-9_+/=-]{16,})['"]?/gi
    let assignMatch: RegExpExecArray | null

    while ((assignMatch = assignmentRegex.exec(text)) !== null) {
      const secretCandidate = assignMatch[1]
      if (secretCandidate.includes('[REDACTED_SECRET')) continue
      if (matchedPositions.has(assignMatch.index)) continue

      const entropy = calculateShannonEntropy(secretCandidate)
      if (entropy > 3.8) {
        matchedPositions.add(assignMatch.index)
        const redacted = '[REDACTED_SECRET:HIGH_ENTROPY_CREDENTIAL]'
        matches.push({
          type: 'High-Entropy Credential',
          raw: secretCandidate,
          redacted,
          position: assignMatch.index
        })

        result = result.replaceAll(secretCandidate, redacted)
      }
    }

    return { redactedText: result, matches }
  }
}

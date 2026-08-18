import { execFile } from 'node:child_process'
import ts from 'typescript'
import type { SyntaxCheckResult } from './types.js'

/**
 * Runs a real parse via the TypeScript compiler's public `transpileModule` API
 * (not a type-check — `reportDiagnostics` surfaces only syntax diagnostics from
 * the parse tree). This correctly understands ES module `import`/`export`
 * syntax, unlike Node's `vm.Script`, which compiles as a classic (non-module)
 * script and rejects every `import`/`export` statement as a syntax error —
 * i.e. it would have flagged this very file as invalid.
 */
function checkWithTypeScriptParser(code: string, language: string): SyntaxCheckResult {
  const result = ts.transpileModule(code, {
    reportDiagnostics: true,
    compilerOptions: {
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.Latest,
      allowJs: true,
      noEmit: true,
    },
  })

  const errors = (result.diagnostics ?? []).filter((d) => d.category === ts.DiagnosticCategory.Error)
  if (errors.length === 0) return { valid: true, language }

  const first = errors[0]
  const message = ts.flattenDiagnosticMessageText(first.messageText, '\n')
  if (first.file && first.start !== undefined) {
    const { line, character } = first.file.getLineAndCharacterOfPosition(first.start)
    return { valid: false, language, error: message, line: line + 1, column: character + 1 }
  }
  return { valid: false, language, error: message }
}

/**
 * Strips string/char literals and comments from a line of Python so bracket
 * counting below doesn't misfire on `"("`, `'}'`, or a `# comment with )`.
 * Deliberately approximate (no triple-quoted-string state carried across
 * lines) — good enough for the single-line-at-a-time bracket count this
 * backs, and only ever a fallback when a real `python3`/`python` interpreter
 * isn't on PATH.
 */
function stripPythonStringsAndComments(line: string): string {
  let result = ''
  let i = 0
  while (i < line.length) {
    const ch = line[i]
    if (ch === '#') break
    if (ch === '"' || ch === "'") {
      const quote = ch
      let j = i + 1
      while (j < line.length && line[j] !== quote) {
        if (line[j] === '\\') j++
        j++
      }
      i = j + 1
      continue
    }
    result += ch
    i++
  }
  return result
}

function checkPythonWithBracketHeuristic(code: string): SyntaxCheckResult {
  const lines = code.split('\n')
  let openParens = 0
  let openBrackets = 0
  let openBraces = 0

  for (let i = 0; i < lines.length; i++) {
    const line = stripPythonStringsAndComments(lines[i])
    for (const char of line) {
      if (char === '(') openParens++
      else if (char === ')') openParens--
      else if (char === '[') openBrackets++
      else if (char === ']') openBrackets--
      else if (char === '{') openBraces++
      else if (char === '}') openBraces--

      if (openParens < 0 || openBrackets < 0 || openBraces < 0) {
        return {
          valid: false,
          language: 'python',
          error: `Unmatched closing bracket/parenthesis at line ${i + 1}`,
          line: i + 1,
        }
      }
    }
  }

  if (openParens !== 0 || openBrackets !== 0 || openBraces !== 0) {
    return { valid: false, language: 'python', error: 'Unclosed parenthesis or bracket in Python file' }
  }

  return { valid: true, language: 'python' }
}

/** Runs `python3 -c "compile(...)"` for a real syntax check; resolves `null` if no interpreter is on PATH or it fails to start. */
function checkPythonWithInterpreter(code: string): Promise<SyntaxCheckResult | null> {
  return new Promise((resolve) => {
    const tryInterpreter = (bin: string, next: () => void) => {
      const child = execFile(bin, ['-c', 'import sys; compile(sys.stdin.read(), "<dsh-agent-sentinel>", "exec")'], (error, _stdout, stderr) => {
        if (error && (error as NodeJS.ErrnoException).code === 'ENOENT') {
          next()
          return
        }
        if (!error) {
          resolve({ valid: true, language: 'python' })
          return
        }
        const lineMatch = stderr.match(/line (\d+)/)
        resolve({
          valid: false,
          language: 'python',
          error: stderr.trim().split('\n').pop() || 'Python syntax error',
          line: lineMatch ? parseInt(lineMatch[1], 10) : undefined,
        })
      })
      child.stdin?.end(code)
    }
    tryInterpreter('python3', () => tryInterpreter('python', () => resolve(null)))
  })
}

export class CodeVerifier {
  /**
   * Verifies syntax of code based on filename extension. JS/TS/JSON use a real
   * parser (the TypeScript compiler API); Python prefers shelling out to a
   * real interpreter when one is on PATH, falling back to a bracket-balance
   * heuristic otherwise.
   */
  public async verifySyntax(filename: string, code: string): Promise<SyntaxCheckResult> {
    if (!code || typeof code !== 'string') {
      return { valid: true, language: 'unknown' }
    }

    const ext = filename.split('.').pop()?.toLowerCase() ?? ''

    switch (ext) {
      case 'json':
        return this.verifyJson(code)
      case 'js':
      case 'mjs':
      case 'cjs':
        return checkWithTypeScriptParser(code, 'javascript')
      case 'ts':
      case 'mts':
      case 'cts':
        return checkWithTypeScriptParser(code, 'typescript')
      case 'py': {
        const viaInterpreter = await checkPythonWithInterpreter(code)
        return viaInterpreter ?? checkPythonWithBracketHeuristic(code)
      }
      default:
        return { valid: true, language: ext || 'text' }
    }
  }

  private verifyJson(code: string): SyntaxCheckResult {
    try {
      JSON.parse(code)
      return { valid: true, language: 'json' }
    } catch (err) {
      const msg = (err as Error).message
      const lineMatch = msg.match(/at position (\d+)/i) || msg.match(/line (\d+) column (\d+)/i)
      let line: number | undefined
      let column: number | undefined

      if (lineMatch) {
        if (lineMatch[2]) {
          line = parseInt(lineMatch[1], 10)
          column = parseInt(lineMatch[2], 10)
        } else if (lineMatch[1]) {
          const pos = parseInt(lineMatch[1], 10)
          const lines = code.slice(0, pos).split('\n')
          line = lines.length
          column = lines[lines.length - 1].length + 1
        }
      }

      const res: SyntaxCheckResult = {
        valid: false,
        language: 'json',
        error: `JSON syntax error: ${msg}`,
      }
      if (line !== undefined) res.line = line
      if (column !== undefined) res.column = column
      return res
    }
  }
}

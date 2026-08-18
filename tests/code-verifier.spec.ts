import { describe, expect, it, vi } from 'vitest'
import { CodeVerifier } from '../src/code-verifier.js'

describe('CodeVerifier', () => {
  const verifier = new CodeVerifier()

  it('handles empty or missing code', async () => {
    expect((await verifier.verifySyntax('test.js', '')).valid).toBe(true)
    expect((await verifier.verifySyntax('test.unknown', 'hello world')).valid).toBe(true)
  })

  it('validates correct JSON', async () => {
    const res = await verifier.verifySyntax('config.json', '{"name": "sentinel", "version": 1}')
    expect(res.valid).toBe(true)
  })

  it('detects invalid JSON syntax and extracts position', async () => {
    const res = await verifier.verifySyntax('config.json', '{\n  "name": "sentinel",\n}')
    expect(res.valid).toBe(false)
    expect(res.error).toContain('JSON syntax error')
    expect(res.line).toBeDefined()
  })

  it('validates correct JavaScript', async () => {
    const res = await verifier.verifySyntax('app.js', 'const x = 10; function foo() { return x * 2; }')
    expect(res.valid).toBe(true)
  })

  it('detects invalid JavaScript syntax', async () => {
    const res = await verifier.verifySyntax('app.js', 'const x = ;\nconst y = 2;')
    expect(res.valid).toBe(false)
  })

  /**
   * Regression guard for a real bug found during audit: the original
   * implementation ran JS/TS through Node's `vm.Script`, which compiles as a
   * classic (non-module) script and rejects `import`/`export` as a syntax
   * error — a near-100% false-positive rate on ordinary modern ES module
   * code, including this very package's own `"type": "module"` source files.
   * Confirmed directly: `new vm.Script('import x from "y"')` throws
   * `SyntaxError: Cannot use import statement outside a module`. Switching to
   * `ts.transpileModule` (which understands ES module syntax) fixes this.
   */
  it('does not false-positive on valid ES module import/export syntax', async () => {
    const res = await verifier.verifySyntax(
      'plugin.js',
      "import { foo } from './bar.js'\nexport const x = 1\nexport function run() { return foo(x) }\n",
    )
    expect(res.valid).toBe(true)
  })

  it('validates correct TypeScript (including ES module syntax) and catches a real syntax error', async () => {
    const res = await verifier.verifySyntax(
      'app.ts',
      "import type { Foo } from './types.js'\ntype Bar = string;\nexport const x: Bar = 'baz';\n",
    )
    expect(res.valid).toBe(true)

    const bad = await verifier.verifySyntax('app.ts', 'const x: string = ;')
    expect(bad.valid).toBe(false)
  })

  it('validates correct Python and detects unclosed parens or unmatched closing bracket', async () => {
    expect((await verifier.verifySyntax('main.py', 'def foo():\n    return (1 + 2)\n')).valid).toBe(true)

    const badUnclosed = await verifier.verifySyntax('main.py', 'def foo():\n    return (1 + 2\n')
    expect(badUnclosed.valid).toBe(false)

    const badUnmatched = await verifier.verifySyntax('main.py', 'def foo():\n    return 1 + 2)\n')
    expect(badUnmatched.valid).toBe(false)
  })

  /**
   * Regression guard: the original bracket-counting heuristic was not
   * string/comment-aware, so a `)` inside a string literal or a `#` comment
   * would misfire as an unmatched bracket. Only meaningful for the heuristic
   * fallback path (no python3/python on PATH); when a real interpreter is
   * available this also passes trivially since the string is valid Python.
   */
  it('does not false-positive on brackets inside strings or comments', async () => {
    const res = await verifier.verifySyntax(
      'main.py',
      'def foo():\n    # a comment with a stray )\n    return "closing paren in a string )"\n',
    )
    expect(res.valid).toBe(true)
  })

  it('falls back to the bracket heuristic when no python3/python interpreter is on PATH', async () => {
    vi.resetModules()
    vi.doMock('node:child_process', () => ({
      execFile: (_bin: string, _args: string[], callback: (error: NodeJS.ErrnoException, stdout: string, stderr: string) => void) => {
        const enoent = new Error('spawn ENOENT') as NodeJS.ErrnoException
        enoent.code = 'ENOENT'
        // Call asynchronously, like the real execFile.
        queueMicrotask(() => callback(enoent, '', ''))
        return { stdin: { end: () => {} } }
      },
    }))

    const { CodeVerifier: MockedCodeVerifier } = await import('../src/code-verifier.js')
    const mockedVerifier = new MockedCodeVerifier()

    const valid = await mockedVerifier.verifySyntax('main.py', 'def foo():\n    return 1\n')
    expect(valid.valid).toBe(true)

    const invalid = await mockedVerifier.verifySyntax('main.py', 'def foo():\n    return (1\n')
    expect(invalid.valid).toBe(false)
    expect(invalid.error).toContain('Unclosed')

    vi.doUnmock('node:child_process')
    vi.resetModules()
  })
})

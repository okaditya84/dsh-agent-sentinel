# dsh-agent-sentinel

[English](README.md) | 中文

`dsh-agent-sentinel` 是为 **[DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness)** 编写的一个 `dsh-plugin`，为 Agent 循环添加四个相互独立、尽力而为（best-effort）的安全层：对工具输出的密钥脱敏、针对破坏性 Shell 命令的黑名单拦截、对文件读取与网页抓取内容的间接提示词注入扫描，以及对文件写入的语法校验。每一次命中都会写入一份仅追加（append-only）的 JSONL 审计日志。

插件接入的是真实存在的 Cordis 扩展点 `ctx.tools.guard()` 与 `tools/post-execute` 瀑布流——与官方 [`@deepseek-ai/dsh-repeat-tool-reminder`](https://github.com/deepseek-ai/deepseek-harness/tree/master/packages/guard/repeat-tool-reminder) 守卫插件使用的扩展点相同。

## 诚实地说明这是什么

以下每一层都是启发式（heuristic）方法，不是保证。在启用 `strictMode` 或把本插件当作唯一安全网之前，请先读完这一节。

- **密钥脱敏** —— 基于正则表达式与香农熵（Shannon entropy）扫描。能识别已知格式的密钥（OpenAI/DeepSeek/GitHub/AWS/Stripe/Anthropic 密钥、私钥块、JWT、数据库连接字符串）以及形如 `KEY=...` 的通用高熵赋值。对没有对应规则的密钥格式无能为力；并且只检查 `content`（文本）块——如果 `PostToolDecision` 携带的是裸 `value` 而非 `content`，插件会记录一条 `value_result_not_scanned` 审计事件，但不会去扫描它，因为安全地重写 `value`需要框架层面的重新校验，这不是本插件能做到的。
- **命令拦截器** —— 针对已知破坏性命令形态（`rm -rf /`、`find / -delete`、磁盘擦除、`curl | bash`、`chmod -R 777 /` 等）的固定正则黑名单。**这是纵深防御（defense-in-depth），不是沙箱。** 它并不解析 shell 语法，因此变量间接引用（`T=/; rm -rf $T`）、命令替换，或者规则集里尚未收录的工具都可能绕过它。如需真正的隔离保证，请配合真实的沙箱/权限方案（`@deepseek-ai/dsh-sandbox-*`、`@deepseek-ai/dsh-user-approval`）一起使用。
- **提示词注入扫描器** —— 针对常见指令覆盖/越狱措辞与零宽 Unicode 字符的正则匹配。每条规则的严重度权重是人工设定的，并非来自任何实测检测率的校准概率。
- **语法校验器** —— 对 JS/TS 使用 TypeScript 编译器的 `transpileModule` 做真实解析（能正确理解 ES 模块的 `import`/`export` 语法），对 JSON 使用 `JSON.parse`；对 Python，若 `PATH` 中存在真实的 `python3`/`python` 解释器则直接调用它做编译检查，否则回退到一个能感知字符串/注释的括号配对启发式算法。

## 快速开始

```bash
pnpm add dsh-agent-sentinel
```

### 通过 Cordis 组合配置文件挂载（`cordis.yml`）

```yaml
- id: sentinel
  name: 'dsh-agent-sentinel'
  config:
    redactSecrets: true
    blockDangerousCommands: true
    detectPromptInjections: true
    verifyCodeSyntax: true
    auditLogPath: '.sentinel-audit.jsonl'
    strictMode: false
```

更多配置项、编程式挂载示例及关于 `@deepseek-ai/dsh-*` 依赖包目前无法独立安装（`@deepseek-ai/dsh-type-meta` 在 npm 公共仓库上返回 404）问题的说明，请参见英文 [README.md](README.md)。

## 许可证

MIT © Aditya Jethani

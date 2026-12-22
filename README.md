# ai-reviewer-action

Security checks for pull requests, in one GitHub Action:

| Step | Tool | Blocks the PR |
|---|---|---|
| Secrets | Gitleaks (`--redact`, values never printed) | Yes |
| Dependencies | OSV-Scanner on lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `composer.lock`) | Only with `dependency-check: block` |
| API inventory | Static scan of routes (Express, Next.js, Laravel, plain Node.js http) and OpenAPI specs | No (information only) |
| AI review | A Claude model (Claude API) or an OpenRouter model reviews the diff (skipped when Gitleaks finds a secret, so the secret is not sent) | Yes |
| Report | `security-report.json` + summary on the job page + workflow artifact | No |

## Usage

```yaml
name: Security & AI Code Review
on:
  pull_request:
    branches: [main, staging]
jobs:
  review:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: read
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: tergitran/ai-reviewer-action@v1
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
```

### Choosing the AI provider

The review runs on the Claude API or on OpenRouter. Pass the key of the provider you use; `ai-provider: auto`
(the default) picks the Claude API when `anthropic-api-key` is set, otherwise OpenRouter. To keep both keys and
switch, set `ai-provider` explicitly, for example from a repository or organization variable:

```yaml
      - uses: tergitran/ai-reviewer-action@v1
        with:
          ai-provider: ${{ vars.AI_PROVIDER || 'anthropic' }}   # 'anthropic' or 'openrouter'
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
          openrouter-api-key: ${{ secrets.OPENROUTER_API_KEY }}
          openrouter-model: ${{ vars.OPENROUTER_MODEL || 'deepseek/deepseek-chat' }}
```

With the Claude API the action calls the official `@anthropic-ai/sdk` and requests the server-side refusal
fallback (`fallbacks: "default"`), so a request that one model declines can be answered by another.
The model that answered and the token counts are written to `ai-review.json` (`usage`).

## Inputs

| Input | Default | Description |
|---|---|---|
| `ai-provider` | `auto` | `anthropic`, `openrouter` or `auto` (Claude API when `anthropic-api-key` is set) |
| `anthropic-api-key` | `''` | Claude API key |
| `anthropic-model` | `claude-sonnet-5-5` | Claude model for the AI review |
| `openrouter-api-key` | `''` | OpenRouter API key |
| `openrouter-model` | `deepseek/deepseek-chat` | OpenRouter model for the AI review |
| `base-ref` | `github.base_ref` | Branch to compare against |
| `gitleaks-license` | `''` | Gitleaks license (GitHub organizations only) |
| `dependency-check` | `warn` | `warn`, `block` or `off` |
| `on-error` | `fail` | When the AI review cannot run: `fail` blocks the PR, `warn` passes with a warning |
| `api-inventory` | `true` | List API routes and the routes added or removed by the PR |
| `report` | `true` | Write `security-report.json` and upload it as an artifact |
| `report-retention-days` | `90` | Days to keep the report artifact |

Outputs: `result` (`pass`, `warn` or `fail`) and `report-path` (path of `security-report.json` on the runner).

## Running the review script locally

`ai-review.mjs` reads the same settings from environment variables (or a `.env` file in the current folder):
`AI_PROVIDER` (`anthropic`, `openrouter`, `auto`), `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL`, `OPENROUTER_API_KEY`,
`OPENROUTER_MODEL`. The Claude API needs the SDK: run `npm ci --omit=dev` in this folder once.

```bash
node ai-review.mjs origin/main                          # auto: Claude API if ANTHROPIC_API_KEY is set
AI_PROVIDER=openrouter node ai-review.mjs origin/main   # force OpenRouter
```

## Security report

Each run uploads an artifact named `security-report-<run id>-<attempt>-<job>` that holds:

- `security-report.json`: the combined report (below)
- `osv.json`: full OSV-Scanner output
- `api-inventory.json`: every route found
- `ai-review.json`: AI review details, including the model's raw answer

To download the reports of a repository, for example to build a dated report for a client:

```bash
gh run list --repo OWNER/REPO --workflow "Security & AI Code Review" --json databaseId,createdAt
gh run download <run id> --repo OWNER/REPO --pattern 'security-report-*'
```

Artifacts are visible only to people with read access to the repository and are deleted after `report-retention-days`. Copy them elsewhere to keep them longer.

### `security-report.json` (schemaVersion 1)

```jsonc
{
  "schemaVersion": 1,
  "generatedAt": "2026-12-15T10:25:22.269Z",   // UTC
  "result": "fail",                              // pass | warn | fail
  "repository": "OWNER/REPO",
  "event": "pull_request",
  "pullRequest": { "number": 17, "title": "...", "url": "...", "author": "github-login" },
  "baseRef": "main", "baseSha": "...", "headRef": "feature-x", "headSha": "...",
  "runId": "...", "runAttempt": "1", "runUrl": "https://github.com/OWNER/REPO/actions/runs/...",
  "actionRef": "v1",
  "checks": {
    "secrets": {                                  // pass | fail | error | skipped
      "status": "fail",
      "findings": [{ "rule": "aws-access-token", "file": ".env", "line": 5, "commit": "abc1234",
                     "fingerprint": "abc1234:.env:aws-access-token:5" }]
    },
    "dependencies": {                             // pass | warn | fail | no_lockfile | error | skipped | off
      "status": "warn", "mode": "warn", "lockfiles": ["yarn.lock"],
      "counts": { "total": 7, "bySeverity": { "CRITICAL": 1, "HIGH": 3, "MEDIUM": 3 } },
      "vulnerabilities": [{ "package": "minimist", "version": "1.2.0", "ecosystem": "npm", "lockfile": "yarn.lock",
                            "id": "GHSA-xvch-5gv4-984h", "cve": ["CVE-2021-44906"], "severity": "CRITICAL", "cvss": 9.8,
                            "summary": "...", "fixedIn": ["1.2.6"], "url": "https://osv.dev/vulnerability/..." }]
    },
    "aiReview": {                                 // pass | warn | fail | error | skipped
      "status": "fail", "result": "violations", "model": "...",
      "findings": [{ "file": "src/wallet.js", "line": 11, "category": "...", "message": "..." }],
      "filesReviewed": ["src/wallet.js"], "filesNotSentToAI": [], "filesNotReviewed": [], "diffCut": null,
      "incomplete": false
    },
    "apiInventory": {                             // info | skipped | off
      "status": "info",
      "summary": { "frameworks": ["express"], "total": 8, "authNotDetected": 4, "notInSpec": 5 },
      "routes": [{ "method": "GET", "path": "/api/users/:id", "file": "src/routes/users.js", "line": 3,
                   "framework": "express", "middleware": ["verifyToken"], "auth": "middleware", "inSpec": true }],
      "changes": { "base": "origin/main", "added": [], "removed": [] }
    }
  }
}
```

Notes:

- Secret values are never in the report. Gitleaks runs with `--redact`, and only the rule, file, line and commit are copied.
- `auth` in the API inventory is a guess from middleware names (`auth`, `jwt`, `sanctum`, `isAdmin`, ...). `not-detected` means no such middleware was found; the handler may still check the user itself.
- The inventory reads the code and does not run it. Routes built dynamically (loops, config files) are not found.

## Tests

```bash
node --test test/*.test.mjs
```

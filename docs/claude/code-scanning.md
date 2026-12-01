# Code scanning: Semgrep, with CodeQL kept switched off

Since 2026-12-01 this repo's code is scanned by **Semgrep** (`.github/workflows/semgrep.yml`), the same scanner as
`enkryptai-sdk` and `mcp-scanner`. **CodeQL** (`.github/workflows/codeql.yml`) stays in the repo with its triggers
switched off (it only runs by hand, `workflow_dispatch`), so it can be switched back on.

## Why CodeQL was switched off

- **Where it came from.** Nobody chose CodeQL for this repo specifically. On 2026-11-18 an org admin applied
  GitHub's **"GitHub recommended"** security configuration to every repo in the org. That configuration turns on
  CodeQL default setup. Only public repos got it, because CodeQL is free for them; it failed on every private repo.
  Before that, this repo had no code scanning in CI. It was onboarded to semgrep.dev on 2026-08-20 (findings fixed in
  #49, v2.2.3), the same day as enkryptai-sdk and mcp-scanner, but its `semgrep.yml` never landed until 2.2.9.
- **Why it broke.** Around 2026-11-27 the `enkryptai` org turned on an **IP allow list**:
  - On **GitHub-hosted runners**, CodeQL's analyze step calls the Actions API (`GET /repos/.../actions/runs/{id}`),
    which returns 403 "your IP address is not permitted". Every other workflow here works on hosted runners,
    because this repo is public.
  - The **self-hosted ARC runners** (`arc-runner-4core`), which the private repos moved to, are in the runner
    group `eks-dev-arc`. That group has `allows_public_repositories: false`, so jobs from this repo queue forever.
  - Default setup also can't target the ARC runners, because they register with no labels (the API returns 422).
    That's why CodeQL became a workflow file in 2.2.9.
- **Why Semgrep works.** `semgrep ci` sends results to semgrep.dev, not the GitHub API, so the IP allow list
  doesn't affect it on hosted runners.

## Semgrep setup

- The job uses the repo secret **`SEMGREP_APP_TOKEN`**, set on 2026-08-20. To rotate it, create a CI token at
  semgrep.dev (Settings → Tokens) and run `gh secret set SEMGREP_APP_TOKEN -R enkryptai/secure-mcp-gateway`.
- Findings appear in the semgrep.dev dashboard, not in GitHub's Security tab.
- Fork PRs don't run it, because GitHub gives them no secrets (see the job's `if:`).

## Switching CodeQL back on

Do this only once CodeQL can reach the GitHub API, in one of these ways:

1. DevOps creates a runner group that allows public repos, limited to this repo and to `codeql.yml`. Set
   `runs-on` to that scale set, and keep CodeQL to push and schedule triggers so fork PRs never run on our runners.
2. GitHub larger runners with static IPs, added to the org IP allow list.
3. The org IP allow list is lifted.

Then put back the triggers in `codeql.yml` that it had until 2026-12-01:

```yaml
on:
  push:
    branches: [main, dev]
  pull_request:
    branches: [main, dev]
  schedule:
    - cron: '17 3 * * 1'
  workflow_dispatch: {}
```

 Leave GitHub's default setup
off: two CodeQL configurations on one repo conflict. Semgrep can keep running alongside it, or be removed.

# v1.0.0 Deployment Record (Test VM, 2026-11-02)

> Chinese version: [deploy-v1.0.0.md](./deploy-v1.0.0.md)

> **2026-11-02 addendum**: After the v1.0.0 deployment, env-based seed account bootstrap was added (a wiped / freshly installed environment no longer needs  
> to manually enter AWS accounts), released as **v1.0.1** (the `compose.runtime.yml` image reference was also  
> updated to `iamhub:v1.0.1`, see §4.1 for the commit). Then the baseline management menu moved into the "Sync Management"  
> group (commit 33ea412, v1.0.2); an "Account Management" page was added supporting multi-account entry / edit / disable and  
> connectivity tests (commit d994ace, v1.0.3; i18n nav coverage fix 3168bde; disabled-account sync error fix 51d25b2, v1.0.5; sync page switched to account dropdown + managed-policy dropdown cross-account leak fix 5b57908,  
> current image reference `iamhub:v1.0.6` —  
> multi-account uses ASSUME_ROLE cross-account read-only roles, the platform stores no target-account keys).  
> The rest of this document's procedures are unchanged.

This document records the complete deployment process of v1.0.0 on the test VM (1C/1.4G, `/data/iamhub/`),  
and also serves as the deployment runbook for subsequent versions.

## 4.1 env seed account bootstrap (added in v1.0.1)

At startup, the following env vars are read; if `BOOTSTRAP_AWS_ACCOUNT_ID` is configured, the AWS account is automatically onboarded  
(same Create path as manual `POST /api/v1/aws/account-configs`: STS connectivity check →  
persist to `aws_account_config`; the `aws_account` row is auto-created by the collector on the first sync).  
Idempotent: if the config already exists, skip it without overwriting manual changes; a connectivity failure only logs a WARN and does not block startup.

| env                          | Description                                                | Default               |
| ---------------------------- | ---------------------------------------------------------- | --------------------- |
| `BOOTSTRAP_AWS_ACCOUNT_ID`   | 12-digit account ID; **not set = no account bootstrap**    | empty                 |
| `BOOTSTRAP_AWS_ACCOUNT_NAME` | Display name                                               | `aws-<id>`            |
| `BOOTSTRAP_AWS_SYNC_MODE`    | `CURRENT_CREDENTIALS` | `ASSUME_ROLE` | `CURRENT_CREDENTIALS` |
| `BOOTSTRAP_AWS_ROLE_ARN`     | Required for ASSUME_ROLE; must point to the same account   | empty                 |
| `BOOTSTRAP_AWS_SYNC_ENABLED` | Whether to enable sync                                     | `true`                |

The test VM's `.env` is configured with: `BOOTSTRAP_AWS_ACCOUNT_ID=123456789012`,  
`BOOTSTRAP_AWS_ACCOUNT_NAME=example-readonly-test`. v1.0.1 deployment verification: startup log  
`bootstrap aws account created`, `GET /aws/account-configs` returns that account.

## 4.2 Version and metrics endpoints (2026-11-03)

- **`GET /version`** (public) returns the build version. Local builds report `dev`; for image builds use
  `docker build --build-arg VERSION=v1.0.9`, or at compile time
  `go build -ldflags "-X main.version=v1.0.9" ./cmd/api`. Check here first when troubleshooting audits,
  to avoid "which version is actually running under the same tag".
- **`GET /metrics`** by default only allows loopback access; to scrape across containers / hosts, set
  `METRICS_TOKEN`, and the scraper sends `Authorization: Bearer <token>`. When no token is set,
  non-loopback requests return 403.

## 1. Environment and artifacts

| Item            | Value                                                                                                    |
| --------------- | -------------------------------------------------------------------------------------------------------- |
| Code version    | `e27eb07` (A10 fix) + `ca6742b` (docs), master                                                            |
| Image           | `iamhub:v1.0.0` (sha256 d8841bbf…, 275MB, includes finops-api / sync-worker / platform-token)     |
| Compose         | `/data/iamhub/compose.runtime.yml` (image reference updated to `iamhub:v1.0.0`)           |
| Ports           | API host `18080` (.env `API_PORT`), Postgres `15432`, Redis `16379`                                       |
| Data volumes    | `iamhub_postgres_data` / `iamhub_redis_data`                                              |
| Bootstrap token | `/data/iamhub/data/bootstrap-admin-token.txt` (host-mounted, survives container recreation)       |
| Local build     | cross-compile `CGO_ENABLED=0 GOOS=linux go build` (cmd/api, cmd/sync-worker)                              |

## 2. Build the image

```sh
# Local (Windows Git Bash): cross-compile
cd /d/BaiduSyncdisk/sirius/code/iam-governance-hub
CGO_ENABLED=0 GOOS=linux go build -o out/finops-api-linux ./cmd/api
CGO_ENABLED=0 GOOS=linux go build -o out/sync-worker-linux ./cmd/sync-worker

# Upload to VM (paramiko sftp; note you must go into the bin/ subdirectory, see §6 pitfall 1)
#   out/finops-api-linux   -> /data/iamhub/bin/finops-api
#   out/sync-worker-linux  -> /data/iamhub/bin/sync-worker
#   chmod 755 after upload

# Build on VM (Dockerfile.bin directly COPYs the three prebuilt artifacts under bin/)
cd /data/iamhub
docker build -f Dockerfile.bin -t iamhub:v1.0.0 .
```

## 3. Wipe database (performed for this fresh v1.0.0 deployment; skip this section for routine upgrades)

```sh
# 3.1 Fallback backup (full DB dump to host)
mkdir -p /data/backup
docker exec finops-postgres pg_dumpall -U finops \
  > /data/backup/pre-v1.0.0-$(date +%Y%m%d-%H%M%S).sql
# Actual artifact this time: /data/backup/pre-v1.0.0-20261102-071947.sql (1.9MB)

# 3.2 Stop containers, delete data volumes (irreversible — confirm the backup is in hand)
cd /data/iamhub
docker compose -f compose.runtime.yml down
docker volume rm iamhub_postgres_data iamhub_redis_data

# 3.3 Archive the old bootstrap token (after wiping, the old token does not exist in the new DB; bootstrap again)
mv data/bootstrap-admin-token.txt data/bootstrap-admin-token.txt.pre-v1.0.0.bak
```

## 4. Deploy and first bootstrap

```sh
cd /data/iamhub
docker compose -f compose.runtime.yml up -d
```

The first startup automatically completes:

- postgres / redis initialization (fresh data volumes);
- embedded migrations inside the api container run one by one from `0001_initial_schema` to `0029` (logs show each  
  `migration applied`);
- `admin` bootstrap: the first active `platform_admin` (`BOOTSTRAP_ADMIN_USER_ID=admin`,  
  TTL defaults to 2880h), the new token is written to `data/bootstrap-admin-token.txt` (with a usage comment header,  
  the raw token is the `iamg_…` line);
- sync-worker starts only after the api `/healthz` is green.

## 5. Deployment verification checklist

```sh
# 5.1 All four containers healthy
docker ps --format '{{.Names}} {{.Status}}' | grep finops
#   finops-api / finops-sync-worker / finops-redis / finops-postgres → Up (healthy)

# 5.2 Image is really the new tag (guard against a cached old image, see §6 pitfall 1)
docker image inspect iamhub:v1.0.0 --format '{{.Created}}'
docker exec finops-api md5sum /app/finops-api   # compare with the host bin/finops-api md5

# 5.3 Migration and bootstrap logs
docker logs finops-api 2>&1 | grep -v 'migration already applied' | head

# 5.4 Login chain (using the new bootstrap token)
TOK=$(grep -o '"token": "[^"]*"' data/bootstrap-admin-token.txt | cut -d'"' -f4)
curl -s http://127.0.0.1:18080/api/v1/auth/me -H "Authorization: Bearer $TOK"
#   → {"roles":["platform_admin"],"user_id":"admin"}
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/   # SPA → 200

# 5.5 Database is empty
psql: SELECT count(*) FROM aws_account;   -- → 0
```

Verification results this time: all passed (from 2026-11-02 07:20 UTC all containers healthy, admin login 200,  
SPA 200, `aws_account=0`).

## 6. Known pitfalls (must follow)

1. **Binaries must be uploaded to the `bin/` subdirectory**: `Dockerfile.bin` does  
   `COPY bin/finops-api bin/sync-worker bin/platform-token ./`. If uploaded to the root directory,  
   `docker build` still produces an image (using cached layers) and the container runs the old binaries — use the §5.2 timestamp +  
   md5 comparison to locate it. Hit during this A10 verification.
2. **Bootstrap token file format**: since v1.0.0 it is a text file with a `#` comment header, the raw token on its own line  
   (`iamg_…`); **not JSON**. Using the whole file directly as a Bearer yields a 400 with no logs.
3. **After wiping, the old `data/bootstrap-admin-token.txt` must be archived**: otherwise startup detects that the file  
   exists and skips bootstrap, and the old token in the file does not exist in the new DB → cannot log in.
   |   |   |
   | - | - |
4. **Close-ticket reason only accepts `APPLIED | ABANDONED`**; passing anything else (e.g. DUPLICATE) results in 500.
5. Error classification: the structured refactor was completed on 2026-11-03 (v1.0.8) — service/adapter validation errors  
   are marked with `internal/apperr.ValidationError`, handlers decide 400 by `errors.As` type;  
   the message-prefix whitelist is demoted to a legacy fallback, **no new entries allowed**. New validation messages use  
   `apperr.Validation/Validationf` directly, with no need to sync any list.

## 7. Rollback

```sh
# Image rollback: after changing both image: lines in compose.runtime.yml to the previous version tag
docker compose -f compose.runtime.yml up -d --force-recreate api sync-worker

# Data rollback (full backup before this wipe):
#   /data/backup/pre-v1.0.0-20261102-071947.sql
#   docker exec -i finops-postgres psql -U finops < that file
```

## 8. Follow-up items after this wipe (data back to initial state)

- [x] ~~AWS account (123456789012) needs to be re-onboarded~~ → **automated by v1.0.1 env seed bootstrap**:  
  configure `.env` with `BOOTSTRAP_AWS_ACCOUNT_ID/NAME`, startup auto-creates the account config; then trigger one  
  full sync (Sync Management → Sync now, or `POST /api/v1/aws/account-configs/1/sync`)  
  to complete onboarding. 2026-11-02 07:51 UTC sync SUCCEEDED: 143 principals / 148 policies / 23 groups.
- [x] ~~Approver bindings need to be reconfigured~~ → bound on 2026-11-02: account 123456789012 bound to  
  admin + alice (satisfies the AUTO minimum network: after excluding the submitter, ≥1 person remains). Binding via  
  `PUT /aws/accounts/:id/approvers` (the approver entry on each account card on the sync accounts page),  
  isolated per account; reverse lookup `GET /aws/approver-bindings/:userID` lists the accounts a user approves.
- [ ] The full baseline PR #45 (example-org/iam-infra) is still in flight: before merge, that repo's main has no platform declarations,  
  so the first full baseline publish will regenerate the same set of files; **manually closing PR #45 is recommended** to avoid  
  duplication with the new baseline PR
- [ ] All old tokens are invalid (`platform_token` has been cleared): after admin logs in with the new bootstrap token,  
  reissue tokens and add roles for alice and others as needed (original F5 to-do)
- [ ] Revoke the bootstrap token in the frontend "Settings → Token Management" (the official recommendation in the file-header comment)

## 9. CI apply callback API (optional, 2026-11-03, v1.0.7+)

**This is optional; the consumer decides whether to integrate it; the platform does not require it.** Three ways to close a ticket:

| Integration method        | Ticket close timing                          | apply failure visibility             |
| ------------------------- | -------------------------------------------- | ------------------------------------ |
| No callback (default)     | auto-close after PR merge (fallback)         | only in CI logs                      |
| With callback             | close after apply returns `succeeded`        | platform logs it, ticket not closed  |
| Fully manual              | admin closes manually                        | confirmed by a human                 |

Not using the callback does not affect the publish and merge chain; it only changes "when the ticket is closed and whether failures leave a trace". The  
API and examples below are for those who choose to integrate.

- **`POST /api/v1/tickets/:no/apply-result`** (platform_admin)  
  |  |  |  
  | --- | --- |
- Body: `{"status":"succeeded|failed","commit_sha":"...","ci_url":"...","note":"..."}`
- `succeeded` → close ticket APPLIED + immediately sync that account's inventory; `failed` → log only, no close; duplicate callbacks are idempotent.
- Issue a dedicated CI runner token, either of two methods:

  **Method 1: issue via UI (recommended)** — on the user management page (/users), click  
  "Token" on the target user's row → fill in a name (e.g. `ci-runner`) and validity period (default 720 hours) in the dialog →  
  after issuance, the secret `iamg_...` is **shown only once**, copy it immediately; the same dialog lets you list / revoke at any time.

  **Method 2: issue via CLI**:

```sh
docker exec finops-api sh -c '/app/platform-token -user-id admin -name ci-runner'
# The token field in the output JSON is iamg_..., CI side uses Authorization: Bearer <token>
```

- **Full CI example (GitHub Actions, recommended)** — after merge, automatically apply the merged  
  Terraform, then call back to the platform. The platform PR's file structure is  
  `<terraformPath>/account-<AWS account ID>/<key>.tf`; running apply from the Terraform module root  
  directory covers all accounts:

```yaml
name: iam-apply

on:
  push:
    branches: [main]   # triggered when the platform baseline PR merges; can also use pull_request: closed + merged

permissions:
  contents: read
  id-token: write       # required if using OIDC AssumeRole to AWS

jobs:
  apply:
    runs-on: ubuntu-latest
    outputs:
      result: ${{ steps.apply.outcome }}
    defaults:
      run:
        working-directory: ${{ vars.TERRAFORM_DIR }}   # Terraform module root, e.g. terraform/
    steps:
      - uses: actions/checkout@v4

      - uses: hashicorp/setup-terraform@v3
        with:
          terraform_version: 1.9.x

      - name: Terraform Init
        id: init
        run: terraform init -input=false

      - name: Terraform Apply
        id: apply
        run: terraform apply -auto-approve -input=false
        # In production, recommend running plan first, saving the artifact for review, then applying with the plan file:
        # run: terraform apply -auto-approve -input=false tfplan

  notify-platform:
    needs: apply
    if: always()
    runs-on: ubuntu-latest
    steps:
      - name: Report apply result to IAM platform
        run: |
          STATUS=succeeded
          if [ "${{ needs.apply.outputs.result }}" != "success" ]; then STATUS=failed; fi
          curl -sf -X POST "${{ vars.PLATFORM_URL }}/api/v1/tickets/${{ vars.TICKET_NO }}/apply-result" \
            -H "Authorization: Bearer ${{ secrets.PLATFORM_TOKEN }}" \
            -H "Content-Type: application/json" \
            -d "{\"status\":\"$STATUS\",\"commit_sha\":\"${{ github.sha }}\",\"ci_url\":\"${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}\"}"
```

- **Full CI example (GitLab CI)**:

```yaml
iam-apply:
  image: hashicorp/terraform:1.9
  stage: deploy
  rules:
    - if: '$CI_PIPELINE_SOURCE == "push" && $CI_COMMIT_BRANCH == "main"'
  script:
    - cd "${TERRAFORM_DIR:-terraform}"
    - terraform init -input=false
    - terraform apply -auto-approve -input=false
  after_script:   # call back even if apply fails; $CI_JOB_STATUS reflects this job's result
    - |
      STATUS=failed
      if [ "$CI_JOB_STATUS" = "success" ]; then STATUS=succeeded; fi
      curl -sf -X POST "$PLATFORM_URL/api/v1/tickets/$TICKET_NO/apply-result" \
        -H "Authorization: Bearer $PLATFORM_TOKEN" \
        -H "Content-Type: application/json" \
        -d "{\"status\":\"$STATUS\",\"commit_sha\":\"$CI_COMMIT_SHA\",\"ci_url\":\"$CI_JOB_URL\"}"
```

Key points:

  - **Status value mapping (both CI systems must convert explicitly)**: the platform only accepts lowercase `succeeded`/`failed`
    (case-sensitive; any other value → 400). GitHub Actions step outcome and GitLab
    CI job status both report success as `success` — it must be converted to `succeeded`;
    `canceled`/`cancelled` are always mapped to `failed` (platform semantics = no close, log only, safe).
  - `TICKET_NO` can be parsed from a branch-name convention (e.g. `iam/IAM-XXXX-...`), or looked up by PR number in a pre-apply  
    step calling the platform API; when multiple tickets are merged in one PR, call back per ticket (idempotent and safe).
  - `PLATFORM_TOKEN`: stored as a repo secret in GitHub / as a CI/CD variable in GitLab  
    (masked); `PLATFORM_URL`, `TERRAFORM_DIR` stored as variables.
  - For AWS credentials, recommend OIDC AssumeRole to an apply-dedicated role; never use plaintext AK/SK.
  - After a `succeeded` callback, the platform immediately syncs the inventory; for `failed`, the platform only logs and does not close,  
    and the merge auto-close fallback still applies (see A1 decision).

### 9.1 Actual wiring on the test machine (landed 2026-11-05, GitHub Actions + self-hosted runner)

The examples above are for the consumer's reference. The test environment has been wired up and verified this way, as follows;  
for production, just copy the structure and replace the credential source:

- **Repository**: `example-org/iam-infra` (public). The workflow is in
  `.github/workflows/iam-apply.yml`: `pull_request: closed` (only runs if merged) +
  `workflow_dispatch` (`mode: plan|apply`).
- **Runner**: self-hosted on the VM (`/opt/actions-runner`, systemd service
  `actions.runner.example-org-iam-infra.finops-vm-runner`, label `iam-ci`,
  running user `runner`). AWS credentials and `PLATFORM_TOKEN` are in
  `/etc/iamhub-ci.env` (600), injected into the runner service process via the systemd override `EnvironmentFile`
  → workflow steps inherit them directly, zero secrets in the repository.
- **Callback**: `PLATFORM_URL=http://127.0.0.1:18080` (runner and platform on the same machine,
  no public exposure). Ticket PR branch `iam-ticket/iam-XXX` → restore the ticket number to uppercase →
  `POST /tickets/:no/apply-result`; baseline PRs (`baseline/...`) do not call back.
- **Terraform details (three pitfalls)**:
  1. Terraform does not recursively load subdirectories → the workflow runs `-chdir` init / plan / apply per `account-*` directory;
     `versions.tf` goes at the module root; if missing, copy it into the account directory.
  2. `-backend-config=...` must be paired with an explicit `backend` block, otherwise it is silently ignored.
     **Migrated to S3 backend from 2026-11-05**: `backend "s3" {}` (partial config),
     the workflow injects `-backend-config=bucket=example-state-bucket
     key=iam-governance-hub/<account-dir>/iam/terraform.tfstate
     region=ap-southeast-1 use_lockfile=true` at init. S3 native locking
     (`*.tflock`) requires terraform ≥ 1.10 (VM upgraded to 1.17.1).
     `iam-readonly` needs a minimal S3 state policy `tfr-s3-state-backend`
     (ListBucket + Get/Put/Delete on that bucket's `iam-governance-hub/*` prefix).
     Before migration, local state was backed up to
     `s3://example-state-bucket/iam-governance-hub/_backup/pre-s3-migration-20261105.tar.gz`;
     after migration, plan = `No changes` (339 resources), CI dispatch run all green.
     Old local state is kept at `/opt/actions-runner/terraform-state/` (frozen,
     non-authoritative).
  3. VM access to `github.com:443` is intermittently blocked → the main checkout path uses the
     `api.github.com` tarball (stably reachable), with git fetch as fallback retry.
- **First-start state bootstrap**: baseline files come with `import` blocks for automatic import; ticket-generated
  files have no import block (the alice user, 22 group memberships). Memberships
  do not support import → state entries are manually constructed from declared values (after push, refresh cross-checks with
  read-only APIs against actual state). Current plan = `No changes`, CI apply all green.
- **Known limitation**: the sync worker's AK/SK are `iam-readonly` **read-only** credentials.
  CI apply returns 403 for any real change (create / attach / add member) —
  the callback semantics mean "close only if apply succeeds", so before enabling in production CI must be given
  **writable** credentials (dedicated IAM user + minimal IAM CRUD policy, or OIDC AssumeRole).
  Until then CI can only do plan-level validation and drift reporting (§10).
  → **Resolved on 2026-11-05 (Option B: OIDC)**: GitHub OIDC Provider +
  role `tfr-github-ci-apply` (IAMReadOnlyAccess + write policy
  `tfr-ci-iam-apply` + S3 state policy), workflow `id-token: write` +
  in-repo `ci-assume-role.sh` to manually exchange tokens (not the configure-aws-credentials
  action — it downloads from github.com, which is blocked on the VM). `/etc/iamhub-ci.env` keeps only
  PLATFORM_*, and the runner has no long-lived AWS credentials. **Two trust-policy pitfalls**: ①the new-format
  sub claim includes IDs (`repo:<owner>@<id>/<repo>@<id>:...`) alongside the classic format;
  ②for a PR merged event, sub is `:pull_request`, not `ref:refs/heads/main`.
  The positive E2E passed (ticket IAM-XXXXXXXXXXXXXXXX: create user → close ticket → sync →
  clean up to zero).
- **Close-ticket gate (A12⑤, from 2026-11-05)**: platform-side env var
  `IAM_CI_APPLY_CALLBACK=true` (injected into the compose api service; defaults to false to preserve the
  "merge = close" GitLab / no-CI semantics). When enabled, `GitStatusPoller`, upon observing a merge, no longer closes immediately,
  but decides based on commit status `finops/terraform-apply`:
  success → close ticket APPLIED; failure / no status for a while → **do not close, hold for manual handling**
  (no timeout fallback); while waiting, continue polling at 2-minute intervals (budget constrained by
  `MaxPollAttempts`). A missing status counts as unknown (no longer defaults to success).
  The workflow apply job writes that commit status at the end: requires `permissions.statuses:
  write`, and **explicitly injects** `GITHUB_TOKEN: ${{ github.token }}` (it is not
  an automatic Actions env var), and the target SHA must be the **PR head SHA**
  (`github.event.pull_request.head.sha || github.sha`) — `github.sha`
  in a pull_request event is the merge ref, so the poller querying statuses by head SHA will
  not see it. Runtime verification is in ledger A12⑤.
- **apply failure visibility (A12②, from 2026-11-05)**: CI callback `status=failed`
  no longer only writes a log — the platform sets the ticket `git_apply_result`/`git_ci_state` to `FAILED`
  (**ticket status unchanged**, still in `APPROVED` awaiting manual handling), and appends an execution record
  (`apply_result=FAILED`, `merge_state=MERGED`, `remote_url`=`ci_url`,
  `sanitized_error`=`note`), idempotent by `commit_sha`. The top of the detail page then shows a red
  banner "Terraform apply failed, changes not applied", with a "View CI run" jump link.
  **CI-side recommendation**: when calling back `failed`, fill `note` with a readable failure summary (the first line of the terraform
  error is enough), and `ci_url` with that run's URL — those two items are all the on-call person sees.
  A closed ticket receiving a late / out-of-order `failed` callback will not overwrite the terminal state.

For design details, see `phase3-account-baseline-design.md` §12.

### 9.1.1 Self-hosted runner: Dockerization recommendation (quick reproduction path)

The current test machine uses a **bare-metal systemd runner** (`/opt/actions-runner` +
`EnvironmentFile=/etc/iamhub-ci.env`). It works, but for someone who wants to reproduce the whole chain,
you need a long-lived VM and to place the runner binary and credential files on the host. **For new
deployments, recommend using the Docker version of the runner directly** — cheaper to verify and can be destroyed at any time:

```bash
# Minimal verification when platform and runner are on the same machine (PLATFORM_URL points directly to local loopback)
docker run -d --name iam-ci-runner --restart unless-stopped \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /etc/iamhub-ci.env:/run/secrets/iamhub-ci.env:ro \
  --add-host=host.docker.internal:host-gateway \
  -e RUNNER_NAME=iam-ci-runner \
  -e ACCESS_TOKEN=<registration token> \
  -e RUNNER_LABELS=iam-ci \
  myoung34/github-runner:latest
```

Key points:

- **Credentials only in mounted files**: `PLATFORM_TOKEN` etc. are injected via read-only mounts and
  disappear when the container is destroyed; do not bake them into the image or use `docker run -e` (they persist in `docker inspect`).
- **Platform loopback address**: inside the runner container, `http://127.0.0.1:18080` does not work; the callback
  `PLATFORM_URL` must use `host.docker.internal` (`--add-host` already injects it) or the platform container's network alias.
- **OIDC unaffected**: AWS credentials are obtained via `id-token: write` (§9.1); the runner
  itself needs no static AWS credentials — which is why it can be created and deleted on demand.
- **Running docker commands inside a job**: if the workflow needs to operate docker in a job (e.g. build a
  terraform execution environment), mount `docker.sock` or use a Docker-in-Docker image;
  for least privilege prefer the sock mount + only running trusted images.
- **Trade-off vs bare-metal runner**: a bare-metal runner has a simple network path (loopback directly to the platform),
  suitable for a long-lived fixed internal test machine; a Docker runner buys zero residue and reproducibility, suitable
  for demos and external verification.

## 10. CI plan-only drift reporting (optional, 2026-11-04, v1.1.4+)

The platform itself only reads AWS and does not run terraform; the real `plan` runs in the customer's CI. Reporting the
result of `terraform plan -detailed-exitcode` adds an
**external perspective** to drift detection: the platform's self-check compares "declared vs inventory", CI compares "code vs state";
only when both agree can we say nobody bypassed the process.

| Exit code | Meaning           | Platform action                                                                                       |
| --------- | ----------------- | ----------------------------------------------------------------------------------------------------- |
| 0         | No differences    | report empty `findings` → close all `source=ci` findings for that account (clean is a definite result) |
| 2         | Differences exist | report the differing addresses → write / refresh `source=ci` findings                                 |
| 1         | plan failed       | **do not report** (this is not drift, the pipeline is broken; an empty report would wrongly close real drift) |

- **`POST /api/v1/aws/drift-reports`** (platform_admin, using the dedicated CI runner token)

```json
{
  "account_id": "123456789012",
  "commit_sha": "abc123",
  "ci_url": "https://github.com/acme/infra/actions/runs/123",
  "findings": [
    {"resource_address": "aws_iam_role.app", "resource_key": "role:app",
     "kind": "role", "change_type": "attribute", "summary": "plan wants to update"}
  ]
}
```

- The semantics are **replace**: `ci` findings not reported this round are automatically closed; `findings: []` is a valid and most
  valuable input.
- Each entry needs at least `resource_key` or `resource_address`; missing identifiers or an out-of-range `change_type`
  always return 400 (keep the error in the pipeline rather than writing a finding nobody can locate).
- Returns 404 if the account is not managed/adopted.
- Heartbeat shares state with inventory judgment: a report refreshes "last checked"; "last all-green" only advances when the account has no unresolved findings overall.

### 10.0 Post-apply zero-drift verification (wired up, 2026-11-06, C3)

`iam-apply.yml` adds a read-only verification step `plan -detailed-exitcode` after a successful apply
(commit `cb8dc93197`), reporting the result directly to the API in this section, forming C3's "post-apply zero-drift
verification":

- Exit code **0** → report empty `findings` (definitely clean, auto-close stale `ci` findings for that account);
- Exit code **2** → use `terraform show -json` to extract `resource_changes` and report the differences
  (delete→`declared_missing`, others→`attribute`), going through the platform alerting chain;
- Exit code **1** → **do not report** (a broken plan is not drift, an empty report would wrongly close real drift);
- The verify conclusion lands on the ticket timeline via the apply-result callback `note` (`post-apply verify:
  clean=N drift=N broken=N`); the verify step never changes the run's red/green status.
- For dispatch `mode=plan`, both apply and verify are skipped; notify-platform still only calls back for
  `iam-ticket/*` PRs.
- The scheduled plan-only workflow in §10.1 is **not deployed**, covering "someone changing AWS outside of apply".
- **Atomic account scope pinning (from 2026-11-06, iam-infra `f202947c2f`)**: a new
  "Resolve account scope" step was added; apply no longer iterates all `account-*` directories —
  PR events extract the changed account directories via `pulls/files` (fully paginated, >20 pages rejected),
  while dispatch events iterate all. Atomic semantics: the scope is computed once and subsequent steps only consume its output;
  fail-closed (API failure = run failure, empty scope = skip all apply, missing hit directory = error),
  never falling back to "all accounts" — preventing drift changes from unrelated accounts being attributed to the ticket callback.
  Both the positive and empty-scope paths have been E2E'd (run 42158901770 / 42159023256).

### 10.1 GitHub Actions (plan every 6 hours)

```yaml
name: iam-drift-plan

on:
  schedule:
    - cron: "0 */6 * * *"
  workflow_dispatch:

permissions:
  contents: read
  id-token: write        # required when using OIDC AssumeRole to a read-only role

jobs:
  plan:
    runs-on: ubuntu-latest
    env:
      PLATFORM_URL: ${{ vars.PLATFORM_URL }}
      PLATFORM_TOKEN: ${{ secrets.PLATFORM_TOKEN }}   # the CI runner's iamg_... token
      ACCOUNT_ID: ${{ vars.AWS_ACCOUNT_ID }}
      CI_URL: ${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}
    defaults:
      run:
        working-directory: ${{ vars.TERRAFORM_DIR }}
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
        with:
          terraform_version: 1.9.x

      - name: Terraform Init
        run: terraform init -input=false

      - name: Terraform Plan (detailed exit code)
        id: plan
        run: |
          set +e
          terraform plan -input=false -lock=false -out=tfplan -detailed-exitcode
          echo "code=$?" >> "$GITHUB_OUTPUT"
          terraform show -json tfplan > plan.json
          exit 0

      - name: Report to IAM platform
        if: steps.plan.outputs.code != '1'     # 1 = plan failed, do not report
        run: |
          jq -c '{
            account_id: env.ACCOUNT_ID,
            commit_sha: env.GITHUB_SHA,
            ci_url: env.CI_URL,
            findings: ([.resource_changes[]?
              | select(((.change.actions - ["no-op", "read"]) | length) > 0)
              | {resource_address: .address, change_type: "attribute"}]
              | unique_by(.resource_address))
          }' plan.json > report.json
          curl -sf -X POST "$PLATFORM_URL/api/v1/aws/drift-reports" \
            -H "Authorization: Bearer $PLATFORM_TOKEN" \
            -H "Content-Type: application/json" \
            --data @report.json
```

Key points:

- `-lock=false`: a read-only plan should not grab the state lock; if using a separate read-only role, the state is read-only too.
- `unique_by(.address)`: one resource may have multiple changes (create / update / delete); the platform deduplicates by address.
- `set +e` + explicit `exit 0`: exit code 2 from `-detailed-exitcode` is not an error, the step must not fail directly.
- A `delete` in the plan is also reported as `attribute` — the point is "code does not match actual state"; a human decides the specific action based on the evidence on the page.

### 10.2 GitLab CI (scheduled)

```yaml
iam-drift-plan:
  image: hashicorp/terraform:1.9
  stage: verify
  rules:
    - if: '$CI_PIPELINE_SOURCE == "schedule"'
  script:
    - cd "${TERRAFORM_DIR:-terraform}"
    - terraform init -input=false
    - |
      set +e
      terraform plan -input=false -lock=false -out=tfplan -detailed-exitcode
      CODE=$?
      set -e
      if [ "$CODE" = "1" ]; then echo "plan failed; not reporting"; exit 1; fi
      terraform show -json tfplan > plan.json
      jq -c --arg sha "$CI_COMMIT_SHA" --arg url "$CI_JOB_URL" --arg account "$AWS_ACCOUNT_ID" \
        '{account_id: $account, commit_sha: $sha, ci_url: $url,
          findings: ([.resource_changes[]?
            | select(((.change.actions - ["no-op", "read"]) | length) > 0)
            | {resource_address: .address, change_type: "attribute"}]
            | unique_by(.resource_address))}' plan.json > report.json
      curl -sf -X POST "$PLATFORM_URL/api/v1/aws/drift-reports" \
        -H "Authorization: Bearer $PLATFORM_TOKEN" \
        -H "Content-Type: application/json" --data @report.json
```

### 10.3 Two entry points for apply-result callbacks

| Entry point                                                       | When to use | Behavior                                                              |
| ----------------------------------------------------------------- | ----------- | --------------------------------------------------------------------- |
| `POST /api/v1/tickets/:no/apply-result`                           | ticket PR   | `succeeded` → close ticket + immediate sync; `failed` → log only      |
| `POST /api/v1/aws/baseline-publications/:id/apply-result`         | baseline PR | `succeeded` → mark `applied_at` / commit / ci_url; `failed` → log only |

The ticket side can also carry an optional `publication_id`: a single main commit may apply both a ticket PR and a
baseline PR; including it lets the platform know "this baseline was really applied". An ownership mismatch (publication
belonging to another account) is rejected **before** the ticket is closed.

```sh
# Call back after a successful baseline apply (publication_id from the baseline publish page or API)
curl -sf -X POST "$PLATFORM_URL/api/v1/aws/baseline-publications/42/apply-result" \
  -H "Authorization: Bearer $PLATFORM_TOKEN" -H "Content-Type: application/json" \
  -d "{\"status\":\"succeeded\",\"commit_sha\":\"$GITHUB_SHA\",\"ci_url\":\"$CI_URL\"}"
```

Status values only accept lowercase `succeeded` / `failed` (same convention as §9); `failed` does not change the ledger
status — the fact of the merge does not disappear because apply failed.

### 10.4 Webhook egress

`DRIFT_WEBHOOK_URL` (in .env / compose environment) works as soon as it is configured; when not configured, detection still runs,
it just does not push outward.

```json
{
  "event": "drift.detected",
  "occurred_at": "2026-11-04T05:10:00Z",
  "total": 51,
  "truncated": true,
  "findings": [{"id": 12, "aws_account_id": "123456789012", "source": "inventory",
                "resource_key": "role:app", "change_type": "attribute",
                "severity": "HIGH", "status": "OPEN",
                "fields": [{"field": "trust_policy", "declared": "…", "live": "…"}]}]
}
```

- Events: `drift.detected` (inventory detection), `drift.ci_report` (CI report), `drift.publish_conflict` (publish ownership conflict).
- Async, 10-second timeout, **no retry**: losing an alert is better than dragging down sync; the findings themselves are in the DB.
- At most 50 findings per message; beyond that, `truncated=true` with `total`.

### 10.5 Hard checks before baseline apply (must not skip)

A baseline PR rewrites the entire account's declarations. If there is still a **merged but not applied** ticket at that moment,
applying the baseline will overwrite its not-yet-landed results (design §4.4 sequence B). Of the three layers of fallback, two only
provide visibility (reservation MERGED state is visible) or depend on an optional component (CI pre-plan), so this step must
be a manual checklist, not "just take note".

Before merging a baseline PR, confirm item by item:

1. **The account has no MERGED, un-applied ticket reservations**

   ```sql
   SELECT t.ticket_no, t.ticket_type, t.updated_at, r.file_key
   FROM publish_reservation r
   JOIN iam_ticket t ON t.ticket_no = r.ref AND t.account_id = r.account_id
   WHERE r.account_id = <account DBID>
     AND r.channel = 'ticket'
     AND r.status = 'MERGED'
   ORDER BY t.updated_at;
   ```

   Equivalent API: `GET /api/v1/publish-reservations?account_id=<id>&status=MERGED`
   (platform_admin).

2. **For each matching ticket, either apply it first and call back `apply-result`, or explicitly accept that its results
   will be overwritten by the baseline** (record this in the ticket comments).

3. **Immediately run `plan` again after baseline apply completes**; the result must be `No changes`; a non-zero result means
   someone else still manages the same resource — go back to the ownership determination in §4.4.

## 11. Sync performance metrics (C1a, 2026-11-06, v1.1.23+)

The sync path (both the direct api run and the sync-worker share `AWSCollectorService`) has three built-in kinds of
structured metrics, all logged on the `IAM assets collected` slog line, **not written to DB columns**
(C1b will persist them if historical trends are needed).

### 11.1 Implementation details

- **AWS request count**: `awsRequestCounter` (a custom `RoundTripper`) is attached to
  `aws.Config.HTTPClient`; the IAM client and the usage-evidence client of one run share
  the same counter — all AWS API HTTP requests are collected in one place, without wrapping each of the 26
  methods of `awsIAMAPI`.
  - Note: the production `iamFactory` must pass through the incoming config's `HTTPClient`
    (2026-11-06 pitfall: copying only Credentials left the counter permanently at 0, fixed by `2d7a356`).
- **Stage durations**: `syncRunMetrics` records 6 run-level segments
  (ensure_account / credentials / load_previous / collect / persist /
  usage_evidence); `collectIAMAssets` records 7 collection sub-segments internally
  (managed_policies / roles / users / groups / instance_profiles /
  aws_policy_catalog / identity_providers).
- **Request attribution**: request deltas are split at stage boundaries and attributed to the finest-grained sub-stage; a
  parent stage that contains sub-stages (collect) reports only duration; `requests` showing 0 is the expected semantic.
- **Resource counts**: the summary adds `managed_policy_count` /
  `aws_managed_policy_count` (the existing principal / group / instance_profile /
  identity_provider counts are unchanged).

Log fields: `stage_<name>_ms`, `stage_<name>_requests`, `aws_requests_total`.

### 11.2 Baseline data (run 12, 2026-11-06, single account 123456789012)

145 users + 23 groups + 1597 AWS directory policies, full sync about 250 s:

| Stage                        | Duration | Requests |
| ---------------------------- | --------: | -------: |
| collect.roles                | 123 s     | 428      |
| collect.users                | 69 s      | 244      |
| collect.groups               | 29 s      | 107      |
| collect.managed_policies     | 16 s      | 55       |
| collect.aws_policy_catalog   | 5 s       | 16       |
| Others (usage_evidence / persist / …) | ~8 s | ~10 |
| **Total**                    | **~250 s** | **860** |

### 11.3 C1b optimization targets (deferred, pending multi-account pain points)

The two stages roles + users account for **78% of the duration and 78% of the requests** of the whole run — the cost comes from pulling the full
managed-policy documents per principal. C1b's "read only actually attached managed policies" (ListAttachedRolePolicies /
ListAttachedUserPolicies fetch only ARNs, pulling documents on demand) should target these two stages first; next is
bounded concurrency across independent principals (parallel across accounts, serial within an account, retaining AWS throttling retries).

### 9.2 GitLab CI actual wiring (full path working 2026-11-13; incremental path silent failure fixed)

The complete wiring record for GitLab, coexisting with the §9.1 GitHub side. Directory formula
`GITLAB_TERRAFORM_PATH/account-<AWS account ID>` (currently `iam/account-<id>`),
state continues in the original S3 bucket (key `iam-governance-hub/account-<id>/iam/terraform.tfstate`,
region = the bucket's actual region). Runner: docker executor, `network_mode = "host"` (a container
bypassing the host proxy gets TLS EOF, same as §6 pitfall), credentials via IMDS instance profile (SDK default chain,
scripts do not hand-write temporary credentials), `extra_hosts` resolves the internal GitLab domain.

Key points of `.gitlab-ci.yml` (repo root, at the same level as `iam/`): rules do not depend on manual variables
(some versions' rules:if cannot read web-triggered variables, so all MODE / DIFF_ALL checks are in the script);
`resource_group` serializes to avoid state-lock contention; `GIT_DEPTH: "0"`; empty directories `exit 1` directly
(running plan on an empty directory with a full state = a whole-page destroy).

**Incremental-path silent failure (measured 2026-11-13, must read)**: the 08:47 UTC `iam-apply`
(manually triggered via web, no `DIFF_ALL` set, the commit did not touch `iam/account-*/`) produced
**no output at all** after `$ set -eu # collapsed multi-line command`,
going straight to `ERROR: Job failed: exit code 1`, in 1 second end to end. The root cause is GitLab Runner's
bash shell enabling `set -o pipefail` by default:

```sh
DIRS=$(grep "^$TF_ROOT/account-" changed-files.txt | cut -d/ -f2 | sort -u)
#       ^ grep no match → 1 → whole pipeline → 1 → set -e exits immediately, zero output
```

Reproduced locally with `bash -eo pipefail` identically (exit=1, zero output). A related defect: when there are no changes,
the script returns early with `exit 0` but does not write `accounts.txt`, so the immediately following second block
`done < accounts.txt` exits 1 again because the file does not exist. Fixed: add `|| true` to all pipelines that may have no match;
also write an empty `accounts.txt` when skipping; `plan | tee` uses a status file to get the real exit code
(not relying on pipefail, also correct under old ash); the check "whether the directory contains resource `.tf` files"
was moved before copying `versions.tf` (otherwise an empty account directory is misjudged as non-empty and, with a full state,
running plan = a whole-page destroy). The full fixed file is in this repo at
`docs/examples/gitlab-ci.example.yml`; all 10 behavioral cases pass under `bash -eo pipefail`.

**The "already working" conclusion before 2026-11-13 only held for the `DIFF_ALL=true` full path**:
the successful run at 09:02 UTC was the full path (plan produced 1 destroy and apply succeeded). The incremental
path never truly passed; previously treating "empty-spin exit" as "no changes is normal" was a misjudgment.

**merge commit diff trap (hit 2026-11-13, must read)**: after a ticket MR merges normally,
CI still reports "no converged directories" and empty-spin exits — the files did change (membership declarations were removed by the ticket),
but using `git diff-tree` / `git show` (combined diff) on a merge commit to get the file
list yields **empty output**, and a web-triggered pipeline's `CI_COMMIT_BEFORE_SHA`
may be all zeros. Changed-directory calculation must fall back to "before-SHA with first-parent diff":

```sh
BASE=""
if [ -n "$CI_COMMIT_BEFORE_SHA" ] && [ "$CI_COMMIT_BEFORE_SHA" != "0000000000000000000000000000000000000000" ] \
   && git cat-file -e "$CI_COMMIT_BEFORE_SHA^{commit}" 2>/dev/null; then
  BASE="$CI_COMMIT_BEFORE_SHA"
else
  BASE="$(git rev-parse "$CI_COMMIT_SHA^" 2>/dev/null || true)"   # merge commit: first parent
fi
if [ -n "$BASE" ]; then
  PATHS=$(git diff --name-only "$BASE" "$CI_COMMIT_SHA" | grep '^account-' | cut -d/ -f1 | sort -u) || true
else
  PATHS=""
fi
echo "Paths converged by this run (account-*): [$PATHS] (diff base=$BASE)"
```

(Executed inside `$GITLAB_TERRAFORM_PATH`; if PATHS is empty and not DIFF_ALL, exit early,
but **you must print the base and the path list**, otherwise this kind of empty spin cannot be distinguished from "truly no changes".)
The earlier conclusion that "no changes after a ticket merge is normal" was a misjudgment — it was actually this defect; earlier successful applies
all went through the DIFF_ALL manual full path (bypassing diff), which masked the problem. After merging an MR with ticket changes, you must see `changed=[account-<id>]` and plan the corresponding changes for the loop to be closed.

**Baseline apply callback (v1.1.x)**: the MR title carries a trailer
`… — Baseline-Publications: <id>[,<id>…]` (one id per account, N for a batch;
GitLab's default merge commit only carries the MR title, so the trailer must be in the title).
At the end of `iam-apply`'s script (after the loop succeeds) and in after_script (failed fallback), parse
and call back one by one, idempotently:

```sh
# End of script: after all loop iterations succeed, call back succeeded (if no ticket number, call back baseline only)
BPIDS=$(printf '%s' "$CI_COMMIT_MESSAGE" | grep -oE 'Baseline-Publications: [0-9,]+' | head -1 | cut -d' ' -f2)
TICKET=$(printf '%s' "$CI_COMMIT_MESSAGE" | grep -oiE 'IAM-[0-9A-F]{16}([^0-9A-F]|$)' | head -1 | cut -c1-20 | tr '[:lower:]' '[:upper:]' || true)
for bp in $(echo "$BPIDS" | tr ',' ' '); do
  curl -sf -X POST "$PLATFORM_URL/api/v1/aws/baseline-publications/$bp/apply-result" \
    -H "Authorization: Bearer $PLATFORM_TOKEN" -H "Content-Type: application/json" \
    -d "{\"status\":\"succeeded\",\"commit_sha\":\"$CI_COMMIT_SHA\",\"ci_url\":\"$CI_JOB_URL\"}" || true
done
# If TICKET is non-empty, also call back /api/v1/tickets/$TICKET/apply-result (close ticket + sync)
```

**Three meanings of a callback 404 (measured 2026-11-13)**: when apply succeeds but the callback returns 404, the body decides
the conclusion — `wget` only prints one line `404 Not Found`, so you must print the body. The three bodies have different byte counts,
so you can infer from `Content-Length` alone:

| body | Bytes | Meaning | Action |
|---|---|---|---|
| `{"code":"NOT_FOUND","message":"API endpoint not found"}` | 55 | Path starts with `/api/` but no such route (`main.go:688-691`) | Platform version predates the route, or `PLATFORM_URL` includes a path prefix |
| `{"code":"NOT_FOUND","message":"not found"}` | 42 | Path **does not start with `/api/`** (`main.go:698-700` generic branch) | Typically `PLATFORM_URL` has an extra trailing `/` → produces `//api/v1/...`, `HasPrefix` returns false |
| HTML (`<html>…404…`) | — | Request never reached the platform | `PLATFORM_URL` points to a static site / another service |
| `{"code":"NOT_FOUND","message":"IAM ticket not found"}` | 53 | Reached the platform, ticket not in the DB (`ticket_handler.go:623`) | Verify the ticket number and whether CI is calling the same platform environment |

The fixed script therefore adds four things: a unified `http_call` (prints status code + body), a preflight
`GET /api/v1/auth/config` (public route, `main.go:563`; a 404 there means
`PLATFORM_URL` is not the platform root at all, so skip the callback), `normalize_platform_url`
(warn and strip a trailing `/`, otherwise you get the 42-byte case above), and a ticket-number regex with a strict 16-digit boundary
(`IAM-[0-9A-F]{16}` would truncate a 17-digit number into a nonexistent one).

**Another 404 in the logs is not from the platform**: `GET $CI_API_V4_URL/projects/:id/repository/commits/:sha/merge_requests`
(GitLab's "commit → MR" association API). `CI_JOB_TOKEN` cannot read it by default, so 404 is common;
it only affects the best-effort path of "filling in the ticket number / baseline trailer from the MR title" — when the commit message
contains the ticket number, closing is unaffected. Measured 2026-11-13: in the logs, `wget: server returned
error: HTTP/1.1 404 Not Found` appearing before `Ticket: [IAM-...]`, followed by
`✓ Ticket ... callback succeeded`, is exactly this. The fixed version labels it as
`↑ Rejected by GitLab (CI_JOB_TOKEN cannot read the MR for this commit), ignored; does not affect the callback`.

**import sentinel (ledger 25 option 3, prevent address-drift double-writing state)**: the platform side has stripped adopted import blocks
from declaration records (§25 option 1); the sentinel covers cases the generation side cannot judge, such as label rule changes — the plan shape of address drift is very characteristic: **the same plan shows both
import and destroy** (the orphan at the old address is to be destroyed, and the same object is imported at a new address).
Add a guard after plan and before apply:

```sh
CODE=0
terraform -chdir="$d" plan -input=false -out=tfplan -detailed-exitcode 2>&1 | tee "$CI_PROJECT_DIR/plan.out" || CODE=$?
case "$CODE" in
  0) ;; 2) ;; *) echo "✗ plan failed"; exit 1 ;;
esac
if grep -q 'to import' "$CI_PROJECT_DIR/plan.out" && grep -qE '[1-9][0-9]* to destroy' "$CI_PROJECT_DIR/plan.out"; then
  echo "✗ Both import and destroy appear in the same plan: suspected address drift (a label change orphaned the old address, and the same object is being imported at the new address)."
  echo "  Aborting apply. Verify with terraform state list / state show first, then fix with a moved block or manual convergence — do not let apply double-write state."
  exit 1
fi
```

Two more plan-reading facts: an import-only plan's `-detailed-exitcode` returns **0**
(imports do not count as add / change / destroy; logs show "no differences" but apply really imports);
when an address is already in state, Terraform **ignores** an import block for the same address (no error, no duplicate import,
consistent in Terraform 1.13 / 1.15 tests).

**Wiring checklist**: `STATE_BUCKET/STATE_REGION/PLATFORM_URL/PLATFORM_TOKEN`
(Masked+Protected); direct pushes to protected main are forbidden. `PLATFORM_TOKEN` is a bearer token issued by the **platform**
(not a GitLab Project Access Token), and the apply-result route currently uses
`RequireRoles("platform_admin")` (`ticket_handler.go:101`,
`baseline_publication_handler.go:85`), so a least-privilege ordinary token gets 403 — until G3 (CI
dedicated least-privilege role) lands, only a platform_admin-role token can be used. The platform side also needs
`IAM_CI_APPLY_CALLBACK=true` (a prerequisite for ticket callbacks to take effect); the runner's role needs `iam:*` on the target
account and read/write on the state bucket prefix (refresh must read every resource type in state; missing any one yields
AccessDenied).

The fully deployable `.gitlab-ci.yml` is at `docs/examples/gitlab-ci.example.yml`.
**Note**: the copy currently on public repo main is still the 2026-11-12 version, containing the
`set -o pipefail` + `grep` no-match silent-exit defect described above; the 2026-11-13 fixed version is currently only in
the internal repo at the same path (unpublished). For the GitLab repo's yml, use the fixed version; the public repo example will be
synced after republishing.

## 12. New account onboarding flow (sync → baseline → MR → sync, 2026-12-02)

> English version (same source content, Mermaid diagram and logic identical, only wording in English):
> `docs/new-account-onboarding-flow.en.md`

After adding a new AWS account, follow these four steps. Each step's output is
the next step's input. **Step 4 is not optional** — it closes the
merge → apply → sync window.

```mermaid
flowchart LR
    A["1 Sync<br/>collect AWS snapshot, run A"] --> B["2 Baseline<br/>generate full .tf from run A"]
    B --> C["3 Publish MR<br/>merge → CI apply → close"]
    C --> D["4 Sync<br/>run B succeeds → closed loop"]

    C -. "on publish" .-> E["OPEN<br/>file reservation held"]
    E -->|"MR merged"| F["MERGED<br/>pending confirmation"]
    F -->|"sync 2 succeeds"| G["RELEASED<br/>window closed"]
    D -.-> G
```

**Step-by-step responsibilities:**

1. **Sync 1**: Collect the new account's AWS state and land one successful
   sync run (run A). This is the input for everything downstream (UI:
   "Sync management → Sync now", or
   `POST /api/v1/aws/account-configs/:id/sync`).
2. **Baseline**: The preview job generates the full `.tf` set from the
   **latest successful sync run** (content fingerprint, issue count).
   This step is read-only and takes no reservations.
3. **Publish MR**: Triggered manually by an admin
   (`BaselinePublishService.Create`). On publish, the files involved are
   reserved as **OPEN** (blocking tickets from touching the same file;
   baselines get a 72h TTL auto-release). The MR carries only files whose
   content differs from `main`; if everything matches, no PR is opened
   (`finishUnchanged`). After merge, the reservation is **not** released
   immediately — it moves to **MERGED** and stays pending, because a PR merge
   does not mean AWS has converged yet; CI apply callback / polling close
   comes next.
4. **Sync 2**: run B succeeding means the inventory is confirmed to reflect
   the post-merge state. The sync service releases all MERGED reservations
   for that account inline in `SQLAWSSyncRunRepository.Finish`
   (`aws_sync_run_service.go`), closing the merge → apply → sync window,
   and persists the post-apply inventory snapshot.

**Key semantics (do not treat step 4 as a redundant repeat sync):**

- **A failed sync 2 does not release**: the inventory is still stale, so the
   reservation keeps blocking new publishes of the same file — this prevents
   stacking changes before the apply result is confirmed. The next successful
   sync releases it automatically.
- **Only OPEN blocks**: conflict checks look only at `status = 'OPEN'`; during
   the MERGED hold the file is readable but no new publish of the same file
   is accepted.
- **Baseline reservations have a 72h TTL** (`SweepBaselineExpired`); ticket
   reservations have **no TTL** and must be released manually if stuck.
- **Idempotency key**: baseline publication `(account, sync_run_id)` —
   clicking publish twice on the same run will not open a second MR.
- **MERGED reservations have exactly one release site** (`Finish`). Before
   2026-12-02 there was an equivalent `ReleaseMergedForAccount` method with
   no callers; it was removed. When changing release semantics, edit `Finish`
   only — do not create a second copy.

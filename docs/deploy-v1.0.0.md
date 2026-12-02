# v1.0.0 部署记录（测试 VM，2026-11-02）

> English version: [`deploy-v1.0.0.en.md`](./deploy-v1.0.0.en.md)（内容同源，仅文案为英文；§12 的 Mermaid 图另见 `new-account-onboarding-flow.en.md`）

> **2026-11-02 补记**：v1.0.0 部署后新增 env 种子账号自举（清库/新装环境无需  
> 再手工录 AWS 账号），发布为 **v1.0.1**（`compose.runtime.yml` 镜像引用已同步  
> 改为 `iamhub:v1.0.1`，提交见 §4.1）。随后基线管理菜单迁入「同步管理」  
> 分组（提交 33ea412，v1.0.2）；新增「账号管理」页支持多账号录入/编辑/停用与  
> 连通性测试（提交 d994ace，v1.0.3；i18n nav 覆盖修复 3168bde；禁用账号同步报错修复 51d25b2，v1.0.5；同步页改账号下拉 + 托管策略下拉跨账号泄漏修复 5b57908，  
> 当前镜像引用 `iamhub:v1.0.6`——  
> 多账号走 ASSUME_ROLE 跨账只读角色，平台不存任何目标账号密钥）。  
> 本文其余流程不变。

本文档记录 v1.0.0 在测试 VM（1C/1.4G，`/data/iamhub/`）上的完整部署过程，  
同时作为后续版本的部署操作手册。

## 4.1 env 种子账号自举（v1.0.1 新增）

启动时读取以下 env，配置了 `BOOTSTRAP_AWS_ACCOUNT_ID` 就自动接入 AWS 账号  
（与手工 `POST /api/v1/aws/account-configs` 同一 Create 路径：STS 连通性校验 →  
落 `aws_account_config`；`aws_account` 行由首次同步的 collector 自动补建）。  
幂等：配置已存在即跳过，不覆盖手工改动；连通性失败只 WARN 不阻断启动。

| env                          | 说明                                    | 默认                    |
| ---------------------------- | ------------------------------------- | --------------------- |
| `BOOTSTRAP_AWS_ACCOUNT_ID`   | 12 位账号 ID；**不设置 = 不做账号自举**            | 空                     |
| `BOOTSTRAP_AWS_ACCOUNT_NAME` | 展示名                                   | `aws-<id>`            |
| `BOOTSTRAP_AWS_SYNC_MODE`    | `CURRENT_CREDENTIALS` | `ASSUME_ROLE` | `CURRENT_CREDENTIALS` |
| `BOOTSTRAP_AWS_ROLE_ARN`     | ASSUME_ROLE 必填，须指向同一账号                | 空                     |
| `BOOTSTRAP_AWS_SYNC_ENABLED` | 是否启用同步                                | `true`                |

测试 VM 的 `.env` 已配置：`BOOTSTRAP_AWS_ACCOUNT_ID=123456789012`、  
`BOOTSTRAP_AWS_ACCOUNT_NAME=example-readonly-test`。v1.0.1 部署验证：启动日志  
`bootstrap aws account created`，`GET /aws/account-configs` 返回该账号。

## 4.2 版本与指标端点（2026-11-03）

- **`GET /version`**（公开）返回构建版本。本地构建为 `dev`；镜像构建时用
  `docker build --build-arg VERSION=v1.0.9`，或编译时
  `go build -ldflags "-X main.version=v1.0.9" ./cmd/api`。审计排障时先看这里，
  避免「同一个 tag 下跑的到底是哪版」。
- **`GET /metrics`** 默认只允许回环地址访问；需要跨容器/跨主机抓取时设置
  `METRICS_TOKEN`，抓取端带 `Authorization: Bearer <token>`。未设置 token 时
  非回环请求返回 403。

## 1. 环境与产物

| 项        | 值                                                                                           |
| -------- | ------------------------------------------------------------------------------------------- |
| 代码版本     | `e27eb07`（A10 修复）+ `ca6742b`（文档），master                                                     |
| 镜像       | `iamhub:v1.0.0`（sha256 d8841bbf…，275MB，含 finops-api / sync-worker / platform-token） |
| Compose  | `/data/iamhub/compose.runtime.yml`（镜像引用已改为 `iamhub:v1.0.0`）                 |
| 端口       | API 宿主 `18080`（.env `API_PORT`）、Postgres `15432`、Redis `16379`                              |
| 数据卷      | `iamhub_postgres_data` / `iamhub_redis_data`                                |
| 引导 token | `/data/iamhub/data/bootstrap-admin-token.txt`（宿主挂载，重建容器不丢）                          |
| 本地构建     | 交叉编译 `CGO_ENABLED=0 GOOS=linux go build`（cmd/api、cmd/sync-worker）                           |

## 2. 构建镜像

```sh
# 本地（Windows Git Bash）：交叉编译
cd /d/BaiduSyncdisk/sirius/code/iam-governance-hub
CGO_ENABLED=0 GOOS=linux go build -o out/finops-api-linux ./cmd/api
CGO_ENABLED=0 GOOS=linux go build -o out/sync-worker-linux ./cmd/sync-worker

# 上传到 VM（paramiko sftp；注意必须进 bin/ 子目录，见 §6 坑 1）
#   out/finops-api-linux   -> /data/iamhub/bin/finops-api
#   out/sync-worker-linux  -> /data/iamhub/bin/sync-worker
#   上传后 chmod 755

# VM 上构建（Dockerfile.bin 直接 COPY bin/ 下三个预编译产物）
cd /data/iamhub
docker build -f Dockerfile.bin -t iamhub:v1.0.0 .
```

## 3. 清库（本次 v1.0.0 全新部署执行；日常升级跳过本节）

```sh
# 3.1 兜底备份（全库 dump 落宿主）
mkdir -p /data/backup
docker exec finops-postgres pg_dumpall -U finops \
  > /data/backup/pre-v1.0.0-$(date +%Y%m%d-%H%M%S).sql
# 本次实际产物：/data/backup/pre-v1.0.0-20261102-071947.sql（1.9MB）

# 3.2 停容器、删数据卷（不可逆——确认备份在手）
cd /data/iamhub
docker compose -f compose.runtime.yml down
docker volume rm iamhub_postgres_data iamhub_redis_data

# 3.3 归档旧引导 token（清库后旧 token 在新库中不存在，必须重新自举）
mv data/bootstrap-admin-token.txt data/bootstrap-admin-token.txt.pre-v1.0.0.bak
```

## 4. 部署与首次自举

```sh
cd /data/iamhub
docker compose -f compose.runtime.yml up -d
```

首次启动自动完成：

- postgres / redis 初始化（全新数据卷）；
- api 容器内嵌迁移从 `0001_initial_schema` 到 `0029` 逐条执行（日志逐条  
  `migration applied`）；
- `admin` 自举：首个 active `platform_admin`（`BOOTSTRAP_ADMIN_USER_ID=admin`，  
  TTL 默认 2880h），新 token 写入 `data/bootstrap-admin-token.txt`（含用法注释头，  
  raw token 取其中 `iamg_…` 行）；
- sync-worker 等 api `/healthz` 绿后才启动。

## 5. 部署验证清单

```sh
# 5.1 四容器全部 healthy
docker ps --format '{{.Names}} {{.Status}}' | grep finops
#   finops-api / finops-sync-worker / finops-redis / finops-postgres → Up (healthy)

# 5.2 镜像确实是新 tag（防缓存层旧镜像，见 §6 坑 1）
docker image inspect iamhub:v1.0.0 --format '{{.Created}}'
docker exec finops-api md5sum /app/finops-api   # 与宿主 bin/finops-api 的 md5 对比

# 5.3 迁移与自举日志
docker logs finops-api 2>&1 | grep -v 'migration already applied' | head

# 5.4 登录链路（用新引导 token）
TOK=$(grep -o '"token": "[^"]*"' data/bootstrap-admin-token.txt | cut -d'"' -f4)
curl -s http://127.0.0.1:18080/api/v1/auth/me -H "Authorization: Bearer $TOK"
#   → {"roles":["platform_admin"],"user_id":"admin"}
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/   # SPA → 200

# 5.5 库为空
psql: SELECT count(*) FROM aws_account;   -- → 0
```

本次验证结果：全部通过（2026-11-02 07:20 UTC 起各容器 healthy，admin 登录 200，  
SPA 200，`aws_account=0`）。

## 6. 已知坑（务必遵守）

1. **二进制必须上传到 `bin/` 子目录**：`Dockerfile.bin` 是  
   `COPY bin/finops-api bin/sync-worker bin/platform-token ./`。传到根目录时  
   `docker build` 照常出镜像（用缓存层），容器跑旧二进制——用 §5.2 的时间戳 +  
   md5 对比定位。本次 A10 验证时踩过。
2. **引导 token 文件格式**：v1.0.0 起是带 `#` 注释头的文本文件，raw token 单独一行  
   （`iamg_…`）；**不是 JSON**。直接把整个文件当 Bearer 会得到无日志的 400。
3. **清库后必须归档旧 `data/bootstrap-admin-token.txt`**：否则启动时检测到文件  
   存在会跳过自举，文件里的旧 token 在新库中不存在 → 无法登录。
   |   |   |
   | - | - |
4. **关单 reason 只接受 `APPLIED | ABANDONED`**，传别的（如 DUPLICATE）落 500。
5. 错误分类：2026-11-03（v1.0.8）已完成结构化改造——service/adapter 校验错误  
   用 `internal/apperr.ValidationError` 标记，handler 按 `errors.As` 类型判定  
   400；消息前缀白名单降级为 legacy 兜底，**禁止再加条目**。新增校验文案直接  
   用 `apperr.Validation/Validationf`，无需同步任何清单。

## 7. 回滚

```sh
# 镜像回滚：改 compose.runtime.yml 两个 image: 为上一版本 tag 后
docker compose -f compose.runtime.yml up -d --force-recreate api sync-worker

# 数据回滚（本次清库前的全量备份）：
#   /data/backup/pre-v1.0.0-20261102-071947.sql
#   docker exec -i finops-postgres psql -U finops < 该文件
```

## 8. 本次清库的后续事项（数据回到初始态）

- [x] ~~AWS 账号（123456789012）需要重新接入~~ → **已由 v1.0.1 env 种子自举自动化**：  
  `.env` 配 `BOOTSTRAP_AWS_ACCOUNT_ID/NAME`，启动自动建账号配置；再触发一次  
  全量同步（同步管理 → 立即同步，或 `POST /api/v1/aws/account-configs/1/sync`）  
  即完成接入。2026-11-02 07:51 UTC 同步 SUCCEEDED：143 主体 / 148 策略 / 23 组。
- [x] ~~审批人绑定需要重新配置~~ → 2026-11-02 已绑定：账号 123456789012 绑  
  admin + alice（满足 AUTO 最小组网：剔除提交者后仍剩 ≥1 人）。绑定通过  
  `PUT /aws/accounts/:id/approvers`（同步账号页每张账号卡片的审批人入口），  
  按账号隔离；反查 `GET /aws/approver-bindings/:userID` 可列出用户审批的账号。
- [ ] 全量基线 PR #45（example-org/iam-infra）仍在途：合并前该仓库 main 无平台声明，  
  首次全量基线发布会重新生成同一批文件；**PR #45 建议手动 close**，避免  
  与新基线 PR 重复
- [ ] 旧 token 全部失效（`platform_token` 已清空）：admin 用新引导 token 登录后，  
  按需给 alice 等用户重新发 token、补角色（原 F5 待办）
- [ ] 前端「设置 → Token 管理」里吊销引导 token（文件头注释的官方建议）

## 9. CI apply 回调接口（可选，2026-11-03，v1.0.7+）

**这是可选项，由使用方决定是否接入；平台不强制要求。** 三种关单方式：

| 接入方式 | 关单时机 | apply 失败可见性 |
| --- | --- | --- |
| 不接回调（默认） | PR 合并后自动关单（兜底） | 仅在 CI 日志里 |
| 接回调 | apply 返回 `succeeded` 后关单 | 平台记日志，工单不关单 |
| 纯手工 | 管理员手工关单 | 由人确认 |

不接回调不影响发布与合并链路，只改变「工单何时关、失败是否留痕」。下面的
接口与示例供选择接入时使用。

- **`POST /api/v1/tickets/:no/apply-result`**（platform_admin）  
  |  |  |  
  | --- | --- |
- Body：`{"status":"succeeded|failed","commit_sha":"...","ci_url":"...","note":"..."}`
- `succeeded` → 关单 APPLIED + 立即同步该账号清单；`failed` → 仅记日志不关单；重复回调幂等。
- CI runner 专用 token 签发，两种方式任选：

  **方式一：页面签发（推荐）**——用户管理页（/users）目标用户行点  
  「Token」→ 弹窗内填名称（如 `ci-runner`）与有效期（默认 720 小时）→  
  签发后密钥 `iamg_...` **仅显示一次**，当场复制；同弹窗可随时列表/吊销。

  **方式二：CLI 签发**：

```sh
docker exec finops-api sh -c '/app/platform-token -user-id admin -name ci-runner'
# 输出 JSON 的 token 字段即 iamg_...，CI 侧 Authorization: Bearer <token>
```

- **CI 侧完整示例（GitHub Actions，推荐）**——merge 后自动 apply 合并进来的  
  Terraform，再回调平台。平台 PR 的文件结构是  
  `<terraformPath>/account-<AWS账号ID>/<key>.tf`，apply 在 Terraform 模块根  
  目录执行即可覆盖全部账号：

```yaml
name: iam-apply

on:
  push:
    branches: [main]   # 平台基线 PR 合并即触发；也可用 pull_request: closed + merged

permissions:
  contents: read
  id-token: write       # 如用 OIDC AssumeRole 到 AWS，则必须

jobs:
  apply:
    runs-on: ubuntu-latest
    outputs:
      result: ${{ steps.apply.outcome }}
    defaults:
      run:
        working-directory: ${{ vars.TERRAFORM_DIR }}   # Terraform 模块根目录，如 terraform/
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
        # 生产建议先 plan 存 artifact 审阅，apply 用 plan 文件：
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

- **CI 侧完整示例（GitLab CI）**：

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
  after_script:   # apply 失败也要回调；$CI_JOB_STATUS 反映本 job 结果
    - |
      STATUS=failed
      if [ "$CI_JOB_STATUS" = "success" ]; then STATUS=succeeded; fi
      curl -sf -X POST "$PLATFORM_URL/api/v1/tickets/$TICKET_NO/apply-result" \
        -H "Authorization: Bearer $PLATFORM_TOKEN" \
        -H "Content-Type: application/json" \
        -d "{\"status\":\"$STATUS\",\"commit_sha\":\"$CI_COMMIT_SHA\",\"ci_url\":\"$CI_JOB_URL\"}"
```

要点：
  - **状态值映射（两套 CI 都要显式转换）**：平台只认小写 `succeeded`/`failed`
    （大小写敏感，其余值 400）。GitHub Actions 的 step outcome 与 GitLab 的
    CI job status 的成功值都是 `success`——必须转成 `succeeded`；
    `canceled`/`cancelled` 一律映射 `failed`（平台语义 = 不关单仅记日志，安全）。
  - `TICKET_NO` 可由分支名约定（如 `iam/IAM-XXXX-...`）解析，或 apply 前置  
  步骤调平台 API 按 PR 号反查；多工单同 PR 合并时逐单回调（幂等安全）。
  - `PLATFORM_TOKEN`：GitHub 存 repo secret / GitLab 存 CI/CD variable  
  （masked）；`PLATFORM_URL`、`TERRAFORM_DIR` 存 variable。
  - AWS 凭证建议 OIDC AssumeRole 到 apply 专用角色，禁止 AK/SK 明文。
  - `succeeded` 回调后平台立即同步清单；`failed` 平台仅记日志不关单，  
  merge 自动关单兜底仍在（见 A1 拍板）。

### 9.1 测试机实际接线（2026-11-05 已落地，GitHub Actions + 自建 runner）

上面的示例是给使用方的参考。测试环境已经按此接通并验证，形态如下，
正式环境照抄结构、替换凭证来源即可：

- **仓库**：`example-org/iam-infra`（public）。workflow 在
  `.github/workflows/iam-apply.yml`：`pull_request: closed`（merged 才跑）+
  `workflow_dispatch`（`mode: plan|apply`）。
- **Runner**：VM 自建（`/opt/actions-runner`，systemd 服务
  `actions.runner.example-org-iam-infra.finops-vm-runner`，label `iam-ci`，
  运行用户 `runner`）。AWS 凭证与 `PLATFORM_TOKEN` 在
  `/etc/iamhub-ci.env`（600），经 systemd override 的 `EnvironmentFile`
  注入 runner 服务进程 → workflow step 直接继承，仓库零密钥。
- **回调**：`PLATFORM_URL=http://127.0.0.1:18080`（runner 与平台同机，
  无公网暴露）。工单 PR 分支 `iam-ticket/iam-XXX` → 大写还原工单号 →
  `POST /tickets/:no/apply-result`；基线 PR（`baseline/...`）不回调。
- **Terraform 细节（三个坑）**：
  1. terraform 不递归加载子目录 → workflow 按 `account-*` 目录逐个
     `-chdir` init/plan/apply；`versions.tf` 放模块根、缺则复制进账号目录。
  2. `-backend-config=...` 必须配合显式 `backend` 块，否则被静默忽略。
     **2026-11-05 起迁 S3 backend**：`backend "s3" {}`（部分配置），
     workflow init 时注入 `-backend-config=bucket=example-state-bucket
     key=iam-governance-hub/<account-dir>/iam/terraform.tfstate
     region=ap-southeast-1 use_lockfile=true`。S3 原生锁
     （`*.tflock`）需要 terraform ≥ 1.10（VM 已升 1.17.1）。
     `iam-readonly` 需挂最小 S3 state 策略 `tfr-s3-state-backend`
     （ListBucket + 该桶 `iam-governance-hub/*` 前缀 Get/Put/Delete）。
     迁移前 local state 已备份至
     `s3://example-state-bucket/iam-governance-hub/_backup/pre-s3-migration-20261105.tar.gz`；
     迁移后 plan = `No changes`（339 资源），CI dispatch run 全绿。
     旧本地 state 保留在 `/opt/actions-runner/terraform-state/`（已冻结，
     非权威）。
  3. VM 到 `github.com:443` 间歇被墙 → checkout 主路径走
     `api.github.com` 的 tarball（稳定可达），git fetch 兜底重试。
- **首启 state 引导**：基线文件自带 `import` 块可自动导入；工单生成的
  文件没有 import 块（alice 用户、22 个 group membership）。membership
  不支持 import → 用声明值手工构造 state 条目（push 后 refresh 会用
  只读 API 与实态核对）。当前 plan = `No changes`，CI apply 全绿。
- **已知限制**：同步 worker 的 AK/SK 是 `iam-readonly` **只读**凭证。
  CI apply 对任何真实变更（create/attach/add member）都会 403 ——
  接回调的语义是「apply 成功才关单」，所以正式启用前必须给 CI 一把
  **可写**凭证（专用 IAM 用户 + 最小 IAM CRUD 策略，或 OIDC AssumeRole）。
  在此之前 CI 只能做 plan 级验证与漂移上报（§10）。
  → **2026-11-05 已解决（方案 B：OIDC）**：GitHub OIDC Provider +
  角色 `tfr-github-ci-apply`（IAMReadOnlyAccess + 写策略
  `tfr-ci-iam-apply` + S3 state 策略），workflow `id-token: write` +
  仓库内 `ci-assume-role.sh` 手动换 token（不用 configure-aws-credentials
  action——它要从 github.com 下载，VM 被墙）。`/etc/iamhub-ci.env` 只留
  PLATFORM_*，runner 无任何长期 AWS 凭证。**信任策略两个坑**：①sub
  claim 新版带 ID（`repo:<owner>@<id>/<repo>@<id>:...`）与经典格式并存；
  ②PR merged 事件的 sub 是 `:pull_request` 不是 `ref:refs/heads/main`。
  正向 E2E 已通过（工单 IAM-XXXXXXXXXXXXXXXX：创建用户 → 关单 → 同步 →
  清理归零）。
- **关单门禁（A12⑤，2026-11-05 起）**：平台侧环境变量
  `IAM_CI_APPLY_CALLBACK=true`（compose api 服务注入，默认 false 保持
  「merge 即关单」的 GitLab/无 CI 语义）。开启后 `GitStatusPoller` 观察
  到 merged 不再立即关单，而是按 commit status `finops/terraform-apply`
  判定：success → 关单 APPLIED；failure / 一直无 status → **不关单、挂起
  留人工**（不做超时兜底）；等待期间以 2 分钟间隔继续轮询（预算受
  `MaxPollAttempts` 约束）。缺 status 视为 unknown（不再默认成功）。
  workflow apply job 末尾写该 commit status：需要 `permissions.statuses:
  write`，并**显式注入** `GITHUB_TOKEN: ${{ github.token }}`（它不是
  Actions 的自动环境变量），目标 SHA 必须是 **PR head SHA**
  （`github.event.pull_request.head.sha || github.sha`）——`github.sha`
  在 pull_request 事件里是 merge ref，poller 按 head SHA 查 statuses 会
  看不到。运行期验证见台账 A12⑤。
- **apply 失败的可见性（A12②，2026-11-05 起）**：CI 回调 `status=failed`
  不再只写日志——平台把工单 `git_apply_result`/`git_ci_state` 置 `FAILED`
  （**工单状态不变**，仍留在 `APPROVED` 等人工处置），并追加一条执行记录
  （`apply_result=FAILED`、`merge_state=MERGED`、`remote_url`=`ci_url`、
  `sanitized_error`=`note`），按 `commit_sha` 幂等。详情页顶部随即显示红色
  横幅「Terraform apply 失败，变更未生效」，带「查看 CI 运行」跳转。
  **CI 侧建议**：回调 `failed` 时把 `note` 填成可读的失败摘要（terraform
  报错首行即可），`ci_url` 填该次 run 的 URL——这两项就是值班人员看到的
  全部现场。已关闭工单收到迟到/乱序的 `failed` 回调不会覆盖终态。

设计细节见 `phase3-account-baseline-design.md` §12。

### 9.1.1 自建 runner：Docker 化建议（快速复现路径）

本节当前测试机用的是**裸机 systemd runner**（`/opt/actions-runner` +
`EnvironmentFile=/etc/iamhub-ci.env`）。能跑通，但对想复现整套链路的人来说
需要准备一台长期 VM 并在宿主机上落 runner 二进制与凭证文件。**建议新的
部署直接用 Docker 版 runner**，验证成本低且可随时销毁：

```bash
# 平台与 runner 同机部署时的最小验证（PLATFORM_URL 直接指本机回环）
docker run -d --name iam-ci-runner --restart unless-stopped \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /etc/iamhub-ci.env:/run/secrets/iamhub-ci.env:ro \
  --add-host=host.docker.internal:host-gateway \
  -e RUNNER_NAME=iam-ci-runner \
  -e ACCESS_TOKEN=<registration token> \
  -e RUNNER_LABELS=iam-ci \
  myoung34/github-runner:latest
```

要点：

- **凭证只进挂载文件**：`PLATFORM_TOKEN` 等通过只读挂载注入，容器销毁即
  消失；不要写进镜像或 `docker run -e`（会留在 `docker inspect` 里）。
- **平台回环地址**：runner 容器内 `http://127.0.0.1:18080` 不通，回调
  `PLATFORM_URL` 需改用 `host.docker.internal`（`--add-host` 已注入）或
  平台容器网络别名。
- **OIDC 不受影响**：AWS 凭证走 `id-token: write` 换取（§9.1），runner
  本身不需要任何 AWS 静态凭证——这也是 runner 可以随用随删的原因。
- **job 内跑 docker 命令**：workflow 若需在 job 里操作 docker（如构建
  terraform 执行环境），挂载 `docker.sock` 或改用 Docker-in-Docker 镜像；
  授权最小化优先选 sock 挂载 + 只跑信任镜像。
- **与裸机 runner 的取舍**：裸机 runner 网络路径简单（回环直达平台），
  适合长期固定的内部测试机；Docker runner 换来的是零残留、可复制，适合
  演示与外部验证。

## 10. CI plan-only 漂移上报（可选，2026-11-04，v1.1.4+）

平台自己只读 AWS、不跑 terraform；真正的 `plan` 在客户 CI 里跑。把
`terraform plan -detailed-exitcode` 的结果报上来，等于给漂移检测补上一条
**外部视角**：平台自查比的是「声明 vs 库存」，CI 比的是「代码 vs state」，
两者都对得上才说明没人绕过流程。

| 出口码 | 含义 | 平台动作 |
| --- | --- | --- |
| 0 | 无差异 | 上报空 `findings` → 关闭该账号所有 `source=ci` 的发现（干净是确定结论） |
| 2 | 有差异 | 上报差异地址 → 写入/刷新 `source=ci` 的发现 |
| 1 | plan 失败 | **不要上报**（这不是漂移，是流水线坏了；上报空集会把真实漂移误关） |

- **`POST /api/v1/aws/drift-reports`**（platform_admin，用 CI runner 专用 token）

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

- 语义是**替换**：本轮没报的 `ci` 发现会被自动关闭；`findings: []` 是合法且最
  有价值的输入。
- 每条至少要 `resource_key` 或 `resource_address`；缺标识、`change_type` 越界
  一律 400（把错误留在流水线里，而不是写进一条没人能定位的发现）。
- 账号未纳管返回 404。
- 心跳与库存判定共用：上报即刷新「上次检测」，「上次全绿」只在账号整体无未
  解决发现时前移。

### 10.0 apply 后归零校验（已接线，2026-11-06，C3）

`iam-apply.yml` 在 apply 成功后追加一步只读验证 `plan -detailed-exitcode`
（commit `cb8dc93197`），结果直接上报本节接口，构成 C3 的「apply 后归零
校验」：

- 出口码 **0** → 空 `findings` 上报（确定干净，自动关闭该账号 stale `ci` 发现）；
- 出口码 **2** → `terraform show -json` 提取 `resource_changes` 上报差异
  （delete→`declared_missing`，其余→`attribute`），走平台告警链路；
- 出口码 **1** → **不上报**（plan 坏了不是漂移，空上报会把真实漂移误关）；
- verify 结论随 apply-result 回调 `note` 落工单时间线（`post-apply verify:
  clean=N drift=N broken=N`）；verify 步骤永不改变 run 红绿。
- dispatch `mode=plan` 时 apply/verify 均跳过；notify-platform 仍只对
  `iam-ticket/*` PR 回调。
- §10.1 的定时 plan-only workflow **未部署**，兜「apply 之外有人改 AWS」。
- **账号范围原子圈定（2026-11-06 起，iam-infra `f202947c2f`）**：新增
  "Resolve account scope" 步骤，apply 不再遍历全部 `account-*` 目录——
  PR 事件按 `pulls/files`（分页拉全，>20 页拒绝）提取变更命中的账号目录，
  dispatch 事件遍历全部。原子化语义：范围只算一次、后续步骤只消费其输出；
  fail-closed（API 失败=run 失败、空范围=跳过全部 apply、命中目录缺失=报错），
  绝不回退成"全部账号"——防止无关账号的漂移变更被算到工单回调头上。
  正向/空范围两条路径均已 E2E（run 42158901770 / 42159023256）。

### 10.1 GitHub Actions（每 6 小时 plan 一次）

```yaml
name: iam-drift-plan

on:
  schedule:
    - cron: "0 */6 * * *"
  workflow_dispatch:

permissions:
  contents: read
  id-token: write        # 用 OIDC AssumeRole 到只读角色时必需

jobs:
  plan:
    runs-on: ubuntu-latest
    env:
      PLATFORM_URL: ${{ vars.PLATFORM_URL }}
      PLATFORM_TOKEN: ${{ secrets.PLATFORM_TOKEN }}   # CI runner 的 iamg_... token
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
        if: steps.plan.outputs.code != '1'     # 1 = plan 失败，不上报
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

要点：
- `-lock=false`：只读 plan 不该抢 state 锁；若走了独立只读角色，state 也是只读的。
- `unique_by(.address)`：一个资源可能有多条 change（create/update/delete），平台按地址去重。
- `set +e` + 显式 `exit 0`：`-detailed-exitcode` 的 2 不是错误，不能让 step 直接失败。
- 计划里出现 `delete` 也按 `attribute` 上报——重点是「代码与真实状态不一致」，具体动作由人看页面上的证据。

### 10.2 GitLab CI（定时）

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

### 10.3 apply 结果回调的两个入口

| 入口 | 何时用 | 行为 |
| --- | --- | --- |
| `POST /api/v1/tickets/:no/apply-result` | 工单 PR | `succeeded` → 关单 + 立即同步；`failed` → 仅记日志 |
| `POST /api/v1/aws/baseline-publications/:id/apply-result` | 基线 PR | `succeeded` → 标记 `applied_at` / commit / ci_url；`failed` → 仅记日志 |

工单侧还可以带可选 `publication_id`：一次 main 提交可能同时应用了工单 PR 与
基线 PR，带上它就让平台知道「这份基线真的落地了」。归属不一致（publication
属于别的账号）会在关单**之前**拒绝。

```sh
# 基线 apply 成功后回调（publication_id 从基线发布页或 API 取）
curl -sf -X POST "$PLATFORM_URL/api/v1/aws/baseline-publications/42/apply-result" \
  -H "Authorization: Bearer $PLATFORM_TOKEN" -H "Content-Type: application/json" \
  -d "{\"status\":\"succeeded\",\"commit_sha\":\"$GITHUB_SHA\",\"ci_url\":\"$CI_URL\"}"
```

状态值只认小写 `succeeded` / `failed`（与 §9 同一约定）；`failed` 不改变台账
状态——合并这个事实没有因为 apply 失败而消失。

### 10.4 webhook 出口

`DRIFT_WEBHOOK_URL`（.env / compose environment）配置即用；未配置时判定照跑，
只是不往外推。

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

- 事件：`drift.detected`（库存判定）、`drift.ci_report`（CI 上报）、`drift.publish_conflict`（发布归属冲突）。
- 异步、10 秒超时、**不重试**：告警丢了比把同步拖垮划算，发现本身在库里。
- 单条消息最多 50 条发现，超出 `truncated=true` 并带 `total`。

### 10.5 基线 apply 前的硬性检查（不可跳过）

基线 PR 把整个账号的声明重写一遍。如果此时还有一张**已合并但未 apply** 的工单，
apply 基线会把它还没落地的成果覆盖掉（设计 §4.4 时序 B）。三层兜底里有两层只
提供可见性（预约 MERGED 态可见）或依赖可选组件（CI 前置 plan），所以这一步必须
是人工检查清单，不是「注意到了就行」。

合并基线 PR 之前，逐条确认：

1. **该账号没有 MERGED 未 apply 的工单预约**

   ```sql
   SELECT t.ticket_no, t.ticket_type, t.updated_at, r.file_key
   FROM publish_reservation r
   JOIN iam_ticket t ON t.ticket_no = r.ref AND t.account_id = r.account_id
   WHERE r.account_id = <账号DBID>
     AND r.channel = 'ticket'
     AND r.status = 'MERGED'
   ORDER BY t.updated_at;
   ```

   等价接口：`GET /api/v1/publish-reservations?account_id=<id>&status=MERGED`
   （platform_admin）。

2. **每条命中的工单，要么先 apply 并回调 `apply-result`，要么明确接受它的成果
   会被基线覆盖**（记录在工单评论里）。

3. **基线 apply 完成后立刻再跑一次 `plan`**，结果必须是 `No changes`；非零即
   说明同一资源还有别人在管，回到 §4.4 的归属判定。

## 11. 同步性能指标（C1a，2026-11-06，v1.1.23+）

同步链路（api 直跑与 sync-worker 两条路共用 `AWSCollectorService`）内置三类
结构化指标，全部落在 `IAM assets collected` 这条 slog 上，**不写 DB 列**
（需要历史趋势时再由 C1b 落库）。

### 11.1 实现要点

- **AWS 请求数**：`awsRequestCounter`（自定义 `RoundTripper`）挂在
  `aws.Config.HTTPClient` 上，一次 run 的 IAM 客户端与在用性证据客户端共用
  同一计数器——所有 AWS API HTTP 请求一处收口，不给 `awsIAMAPI` 的 26 个
  方法逐个包装。
  - 注意：生产 `iamFactory` 必须透传传入 config 的 `HTTPClient`
    （2026-11-06 踩坑：只拷 Credentials 导致计数恒为 0，`2d7a356` 修复）。
- **阶段耗时**：`syncRunMetrics` 记录 run 级 6 段
  （ensure_account / credentials / load_previous / collect / persist /
  usage_evidence），`collectIAMAssets` 内部再记采集子级 7 段
  （managed_policies / roles / users / groups / instance_profiles /
  aws_policy_catalog / identity_providers）。
- **请求归因**：请求增量按阶段边界切分，归因到最细粒度子阶段；包含子阶段的
  父阶段（collect）只报耗时，`requests` 显示 0 是预期语义。
- **资源数**：summary 增加 `managed_policy_count` /
  `aws_managed_policy_count`（原有 principal/group/instance_profile/
  identity_provider 数不变）。

日志字段：`stage_<name>_ms`、`stage_<name>_requests`、`aws_requests_total`。

### 11.2 基线数据（run 12，2026-11-06，单账号 123456789012）

145 用户 + 23 组 + 1597 AWS 目录策略，同步全程约 250 s：

| 阶段 | 耗时 | 请求 |
|---|---:|---:|
| collect.roles | 123 s | 428 |
| collect.users | 69 s | 244 |
| collect.groups | 29 s | 107 |
| collect.managed_policies | 16 s | 55 |
| collect.aws_policy_catalog | 5 s | 16 |
| 其余（usage_evidence / persist / …） | ~8 s | ~10 |
| **合计** | **~250 s** | **860** |

### 11.3 C1b 优化靶子（暂缓，待多账号痛点）

roles + users 两段占全程 **78% 耗时、78% 请求**——开销来自逐主体拉全量
托管策略文档。C1b 的「只读实际关联的托管策略」（ListAttachedRolePolicies /
ListAttachedUserPolicies 只取 ARN，按需拉文档）应优先打这两段；其次才是
独立主体有界并发（不同账号可并发、同账号保持串行，保留 AWS 限流重试）。

### 9.2 GitLab CI 实际接线（2026-11-13 全量路径走通；增量路径静默失败已修）

GitLab 侧与 §9.1 GitHub 侧并存的完整接线记录。目录公式
`GITLAB_TERRAFORM_PATH/account-<AWS账号ID>`（当前 `iam/account-<id>`），
state 延续原 S3 桶（key `iam-governance-hub/account-<id>/iam/terraform.tfstate`，
region = 桶真实区域）。runner：docker executor，`network_mode = "host"`（容器
绕过宿主代理会 TLS EOF，同 §6 坑），凭证走 IMDS instance profile（SDK 默认链，
脚本不手写临时凭证），`extra_hosts` 解决内网 GitLab 域名。

`.gitlab-ci.yml`（仓库根目录，与 `iam/` 同级）关键点：rules 不依赖手动变量
（部分版本 rules:if 读不到 web 触发变量，MODE/DIFF_ALL 判断全在 script）；
`resource_group` 串行防抢 state 锁；`GIT_DEPTH: "0"`；空目录直接 `exit 1`
（对空目录拿着满 state 跑 plan = 整页 destroy）。

**增量路径静默失败（2026-11-13 实测，必读）**：08:47 UTC 的 `iam-apply`
（web 手动触发、未设 `DIFF_ALL`、本次提交没动 `iam/account-*/`）在
`$ set -eu # collapsed multi-line command` 之后**一行输出都没有**，
直接 `ERROR: Job failed: exit code 1`，全程 1 秒。根因是 GitLab Runner 的
bash shell 默认带 `set -o pipefail`：

```sh
DIRS=$(grep "^$TF_ROOT/account-" changed-files.txt | cut -d/ -f2 | sort -u)
#       ^ grep 无匹配 → 1 → 整条管道 → 1 → set -e 立即退出，零输出
```

本地用 `bash -eo pipefail` 复现一致（exit=1、零输出）。连带缺陷：无变更时
脚本 `exit 0` 提前返回，却没写 `accounts.txt`，紧接着的第二段
`done < accounts.txt` 会因文件不存在再 exit 1。已修：所有可能无匹配的管道
加 `|| true`；跳过时也先落一个空 `accounts.txt`；`plan | tee` 改用状态文件
取真实退出码（不依赖 pipefail，老 ash 下也正确）；「目录里有没有资源 `.tf`」
的判断提前到复制 `versions.tf` 之前（否则空账号目录被误判非空，拿满 state
跑 plan = 整页 destroy）。修复版完整文件见本仓
`docs/examples/gitlab-ci.example.yml`，10 项行为用例在 `bash -eo pipefail`
下全过。

**2026-11-13 之前「已走通」的结论只成立于 `DIFF_ALL=true` 全量路径**：
09:02 UTC 那次成功 run 就是全量（plan 出 1 destroy 并 apply 成功）。增量
路径从未真正通过，之前把「空转退出」当成「无变更属正常」是误判。

**merge commit 的 diff 陷阱（2026-11-13 踩坑，必读）**：工单 MR 正常合并后
CI 仍报「无收敛目录」空转退出——文件确实变了（membership 声明被工单删除），
但对 merge commit 用 `git diff-tree` / `git show`（combined diff）取文件
列表会得到**空输出**，且 web 手动触发的 pipeline `CI_COMMIT_BEFORE_SHA`
可能为全 0。变更目录计算必须落到「before-SHA 兜底 first-parent diff」：

```sh
BASE=""
if [ -n "$CI_COMMIT_BEFORE_SHA" ] && [ "$CI_COMMIT_BEFORE_SHA" != "0000000000000000000000000000000000000000" ] \
   && git cat-file -e "$CI_COMMIT_BEFORE_SHA^{commit}" 2>/dev/null; then
  BASE="$CI_COMMIT_BEFORE_SHA"
else
  BASE="$(git rev-parse "$CI_COMMIT_SHA^" 2>/dev/null || true)"   # merge commit: 第一父提交
fi
if [ -n "$BASE" ]; then
  PATHS=$(git diff --name-only "$BASE" "$CI_COMMIT_SHA" | grep '^account-' | cut -d/ -f1 | sort -u) || true
else
  PATHS=""
fi
echo "本次执行收敛的 account-*/ 路径：[$PATHS]（diff base=$BASE）"
```

（在 `$GITLAB_TERRAFORM_PATH` 内执行；PATHS 为空且非 DIFF_ALL 时提前退出，
但**必须把 base 与路径列表打出来**，否则这类空转无法与「真无变更」区分。）
此前「工单合并后显示无改动属正常」的结论是误判——实为该缺陷；此前 apply
成功均走 DIFF_ALL 手动全量路径（bypass diff），掩盖了问题。带工单变更的
MR 合并后必须看到 `changed=[account-<id>]` 并 plan 出对应变更才算闭环。

**基线 apply 回调（v1.1.x）**：MR 标题带 trailer
`… — Baseline-Publications: <id>[,<id>…]`（单账号一个 id，批量 N 个；
GitLab 默认 merge commit 只带 MR 标题，所以 trailer 必须进标题）。
`iam-apply` 的 script 末尾（循环成功后）与 after_script（failed 兜底）解析
并逐个回调，幂等：

```sh
# script 末尾：循环全部成功后回调 succeeded（无工单号时只回调基线）
BPIDS=$(printf '%s' "$CI_COMMIT_MESSAGE" | grep -oE 'Baseline-Publications: [0-9,]+' | head -1 | cut -d' ' -f2)
TICKET=$(printf '%s' "$CI_COMMIT_MESSAGE" | grep -oiE 'IAM-[0-9A-F]{16}([^0-9A-F]|$)' | head -1 | cut -c1-20 | tr '[:lower:]' '[:upper:]' || true)
for bp in $(echo "$BPIDS" | tr ',' ' '); do
  curl -sf -X POST "$PLATFORM_URL/api/v1/aws/baseline-publications/$bp/apply-result" \
    -H "Authorization: Bearer $PLATFORM_TOKEN" -H "Content-Type: application/json" \
    -d "{\"status\":\"succeeded\",\"commit_sha\":\"$CI_COMMIT_SHA\",\"ci_url\":\"$CI_JOB_URL\"}" || true
done
# TICKET 非空时再回调 /api/v1/tickets/$TICKET/apply-result（关单+同步）
```

**回调 404 的三种含义（2026-11-13 实测）**：apply 成功、回调却 404 时，body 决定
结论——`wget` 只打一行 `404 Not Found`，必须把 body 打出来。三种 body 字节数
各不相同，光看 `Content-Length` 就能反推：

| body | 字节 | 含义 | 处置 |
|---|---|---|---|
| `{"code":"NOT_FOUND","message":"API endpoint not found"}` | 55 | 路径以 `/api/` 开头但没有该路由（`main.go:688-691`） | 平台版本早于该路由，或 `PLATFORM_URL` 带了路径前缀 |
| `{"code":"NOT_FOUND","message":"not found"}` | 42 | 路径**不以 `/api/` 开头**（`main.go:698-700` 通用分支） | 典型是 `PLATFORM_URL` 末尾多一个 `/` → 拼出 `//api/v1/...`，`HasPrefix` 判 false |
| HTML（`<html>…404…`） | — | 请求没到平台 | `PLATFORM_URL` 指向了静态站/别的服务 |
| `{"code":"NOT_FOUND","message":"IAM ticket not found"}` | 53 | 到了平台，工单不在库里（`ticket_handler.go:623`） | 核对工单号，以及 CI 调的是不是同一套平台环境 |

修复版脚本因此加了四件东西：统一 `http_call`（打印状态码 + body）、预检
`GET /api/v1/auth/config`（公开路由，`main.go:563`；它 404 就说明
`PLATFORM_URL` 根本不是平台根，直接跳过回调）、`normalize_platform_url`
（末尾 `/` 打警告并去掉，否则就是上面 42 字节那一行）、工单号正则卡 16 位边界
（`IAM-[0-9A-F]{16}` 会把 17 位的号截断成不存在的号）。

**日志里另一个 404 不是平台**：`GET $CI_API_V4_URL/projects/:id/repository/commits/:sha/merge_requests`
（GitLab 的"commit → MR"关联接口）。`CI_JOB_TOKEN` 默认读不到它，404 很常见，
只影响"从 MR 标题补工单号/基线 trailer"这一条尽力而为的路径——commit message
里有工单号时完全不影响关单。2026-11-13 实测：日志里 `wget: server returned
error: HTTP/1.1 404 Not Found` 出现在 `工单: [IAM-...]` 之前、随后
`✓ 工单 ... 回调成功`，就是这一条。修复版会把它标成
`↑ GitLab 侧拒绝（CI_JOB_TOKEN 读不到该 commit 的 MR），忽略，不影响回调`。

**import 哨兵（台账 25 方案 3，防地址漂移双写 state）**：平台侧已按声明
记录剥离采纳过的 import 块（§25 方案 1），哨兵兜底 label 规则变更这类生成
侧判不了的场景——地址漂移的 plan 形态非常特征化：**同一个 plan 同时出现
import 和 destroy**（旧地址 orphan 要销毁、同一对象又被 import 到新地址）。
在 plan 之后、apply 之前加一道守卫：

```sh
CODE=0
terraform -chdir="$d" plan -input=false -out=tfplan -detailed-exitcode 2>&1 | tee "$CI_PROJECT_DIR/plan.out" || CODE=$?
case "$CODE" in
  0) ;; 2) ;; *) echo "✗ plan 失败"; exit 1 ;;
esac
if grep -q 'to import' "$CI_PROJECT_DIR/plan.out" && grep -qE '[1-9][0-9]* to destroy' "$CI_PROJECT_DIR/plan.out"; then
  echo "✗ 同一 plan 同时出现 import 与 destroy：疑似地址漂移（label 变化导致旧地址 orphan + 同一对象被 import 到新地址）。"
  echo "  中止 apply。先 terraform state list / state show 核对，再用 moved 块或手工收敛，不要让 apply 双写 state。"
  exit 1
fi
```

另记两个 plan 判读事实：import-only plan 的 `-detailed-exitcode` 返回 **0**
（导入不计入 add/change/destroy，日志会显示「无差异」但 apply 会真导入）；
地址已在 state 时 Terraform 会**忽略**同地址的 import 块（不报错不重复导入，
Terraform 1.13/1.15 实测一致）。

**接线核对清单**：`STATE_BUCKET/STATE_REGION/PLATFORM_URL/PLATFORM_TOKEN`
（Masked+Protected）；main protected 禁直推。`PLATFORM_TOKEN` 是**平台**签发的
bearer token（不是 GitLab Project Access Token），而 apply-result 路由当前是
`RequireRoles("platform_admin")`（`ticket_handler.go:101`、
`baseline_publication_handler.go:85`），最小权限的普通 token 会 403——G3（CI
专用最小权限角色）落地前只能用 platform_admin 角色的 token。平台侧还要
`IAM_CI_APPLY_CALLBACK=true`（工单回调生效的前提）；runner 的 role 需要目标
账号 `iam:*` 与 state 桶前缀读写（refresh 要读 state 里每一种资源，缺一类就
AccessDenied）。

完整可部署版 `.gitlab-ci.yml` 见 `docs/examples/gitlab-ci.example.yml`。
**注意**：公开仓 main 上现存的那份仍是 2026-11-12 版，含上面说的
`set -o pipefail` + `grep` 无匹配静默退出缺陷；2026-11-13 修复版目前只在
内部仓同路径（未发布）。GitLab 仓的 yml 请以修复版为准，公开仓示例待重新
发布后同步。

## 12. 新账号接入后的标准流程（同步 → 基线 → MR → 同步，2026-12-02）

> 英文版（内容同源，Mermaid 图与逻辑一致，仅文案为英文）：
> `docs/new-account-onboarding-flow.en.md`

添加一个新 AWS 账号后，按下面四步走；每一步的产物都是下一步的输入，
**第 4 步不能省**——它负责关闭 merge→apply→同步的窗口。

```mermaid
flowchart LR
    A["① 同步<br/>采集 AWS 快照 run A"] --> B["② baseline<br/>基于 run A 生成全量 .tf"]
    B --> C["③ 发布 MR<br/>合并 → CI apply → 关单"]
    C --> D["④ 同步<br/>run B 成功 → 闭环"]

    C -. "发布瞬间" .-> E["OPEN<br/>文件预约占用"]
    E -->|"PR 合并"| F["MERGED<br/>挂起待确认"]
    F -->|"同步②成功"| G["RELEASED<br/>窗口关闭"]
    D -.-> G
```

**逐步职责：**

1. **同步①**：采集新账号的 AWS 现状，落一次成功的 sync run（run A）。
   这是后面一切的输入源（前端「同步管理 → 立即同步」或
   `POST /api/v1/aws/account-configs/:id/sync`）。
2. **baseline**：预览 job 基于**最新成功的 sync run** 生成全量 `.tf`（内容指纹、
   问题数）。此步只读，不占预约。
3. **发布 MR**：管理员手动触发（`BaselinePublishService.Create`）。发布瞬间把
   本次涉及的文件预约为 **OPEN**（挡住工单动同一文件；基线侧 72h TTL 自动回收）；
   MR 只带与 main 内容不同的文件，全量相同则不开 PR（`finishUnchanged`）。
   合并后预约不是立即释放，转 **MERGED** 挂起——因为 PR 合并 ≠ AWS 已收敛，
   还要等 CI apply 回调 / 轮询关单。
4. **同步②**：run B 成功 = 清单已确认反映合并后的状态。同步服务在
   `SQLAWSSyncRunRepository.Finish`（`aws_sync_run_service.go`）内联释放该账号
   全部 MERGED 预约（merge→apply→同步窗口关闭），并固化 apply 后的库存快照。

**关键语义（务必理解，别当成可省的重复同步）：**

- **同步②失败不释放**：清单还是旧状态，预约继续挡住对同一文件的新发布——
  防止 apply 结果未确认就叠加变更。下次成功同步会自动补释放。
- **只有 OPEN 挡人**：冲突检查只看 `status = 'OPEN'`；MERGED 挂起期间可读、
  但不接受同文件的新发布。
- **基线预约 72h TTL 回收**（`SweepBaselineExpired`），工单预约**没有 TTL**，
  挂死需人工释放。
- **幂等键**：基线台账 `(账号, sync_run_id)`——同一 run 重复点发布不会重开 MR。
- **MERGED 预约的释放只有一处实现**（`Finish`）；2026-12-02 前曾有一个等价的
  `ReleaseMergedForAccount` 方法但无人调用，已删除——改释放语义时只改 `Finish`，
  别再造第二份。


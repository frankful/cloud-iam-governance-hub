# Cloud IAM Governance Hub

[English version](./README.md)

一个以 GitOps 为先的 AWS IAM 治理平台。每一项 IAM 变更——角色、策略、用户、组、挂载关系、成员关系——都会变成一张可评审、可审计的工单。获批的工单会被渲染成 Terraform 文件，发布到你自己的受保护 CI/CD 流水线；**只有这条流水线才会真正操作 AWS**。

## 为什么

- **平台对 AWS 只读。** 它通过一个只读角色采集库存，从不签发访问密钥、控制台密码或登录配置，平台自身绝不写 AWS。
- **工单是变更 IAM 的唯一路径。** 不存在「先改后补工单」的顺序；漂移检测的存在正是为了抓住这种行为。
- **一切可评审、可审计。** 审批、决策、生成的 Terraform、CI apply 结果、库存差异都会留下记录。
- **漂移有安全网。** 库存比对、CI plan 报告、基线发布冲突都收敛到同一种处置：原样接受（重新发布基线）或回滚到声明（预填一张 `UPDATE_*` 工单）。

## 工作原理

```
注册 AWS 账号 → 同步（只读）→ 发布基线 → 开工单
→ 审批 → CI apply → 关单 → 再次同步 → 漂移检测 → 收敛
```

基线发布定义了纳管边界：一个账号只有在它的基线 PR 合并之后才算「已纳管」。完整状态机与逐步接口见 [docs/platform-workflow.md](docs/platform-workflow.md)。

## 快速开始（Docker Compose）

```bash
git clone https://github.com/frankful/cloud-iam-governance-hub.git
cd cloud-iam-governance-hub
cp .env.example .env
```

编辑 `.env`——首次启动时需要注意的设置：

```ini
# 必填：必须修改。示例文件给的是占位符；任意值都行，但不要保留原值
# （它也出现在上方的 DATABASE_URL 中）。
POSTGRES_PASSWORD=<generate one>
# 必填：compose 把 API 发布在 0.0.0.0；开发模式会把任意 X-User-ID 头
# 变成 platform_admin。（.env.example 默认已是此模式。）
AUTH_MODE=api-token
# 可选：首次启动时自动注册该账号（也可在 UI 里添加）
BOOTSTRAP_AWS_ACCOUNT_ID=123456789012
# 首次发布 PR 前必填（在审批之后）：Terraform 仓库
# 以及一个仅对该仓库具备 contents:write + pull_requests:write 权限的 token。
GITHUB_TOKEN=
GITHUB_REPOSITORY=owner/repository
```

其余配置首次启动时都可以保持示例默认值：AWS 凭证见 [docs/aws-credential-setup.md](docs/aws-credential-setup.md)，发布相关设置可以等到真正审批工单时再配。

启动整套服务（Postgres + Redis + API + sync-worker；API 会自动迁移并内嵌前端）：

```bash
docker compose up -d --build
# API: http://127.0.0.1:${API_PORT:-8080}
```

首次构建会在 Docker 内编译前端和四个 Go 二进制——普通机器几分钟，单核机器会明显更久。如果宿主上的 5432 / 6379 / 8080 已被占用，先在 `.env` 里设置 `POSTGRES_PORT` / `REDIS_PORT` / `API_PORT`（对 `.env` 的任何改动都需要 `docker compose up -d --force-recreate`，而不只是 restart）。

构建默认使用上游 Go 模块代理（`proxy.golang.org`）；运行时镜像在构建期不需要下载任何包——它的 CA 证书从 builder 镜像复制而来。中国大陆网络若上游代理缓慢或不可达，请用 `--build-arg GOPROXY=https://goproxy.cn,direct` 构建。在企业 HTTP 代理之后，为 Go/前端下载传入 `--build-arg HTTPS_PROXY=http://proxy:port`。

如果 `curl` 在宿主上可用，但 docker 内每次 HTTPS 拉取都失败（宿主出网经过透明代理 / TUN 设备，而它只捕获宿主本地流量），本 compose 文件的两层都已经跑在宿主网络栈上：构建步骤用 `network: host`，api / sync-worker 容器用 `network_mode: host`（通过 `127.0.0.1` 访问 postgres/redis）。普通 `docker build` 请加 `--network host`；普通网络下的 bridge 部署可以在 `.env` 里保留 `HTTP_PROXY`/`HTTPS_PROXY` 用于出站 AWS/GitHub 调用。

在小型构建 VM（1-2 GB 内存、无 swap）上，Go 构建步骤可能被 OOM 杀掉并报 `signal: killed`。构建已限制编译器并行度（`GOFLAGS=-p=2`）来存活；加 swap 是更持久的解决办法，更大的构建机可以用 `--build-arg GOFLAGS=-p=8` 恢复完整并行度。

首次启动若没有 active 管理员，会把一个 `admin` 登录 token 自举到 `data/bootstrap-admin-token.txt`（权限 0600）。把它粘贴到登录页，然后在你拿到自己的 token 后**在 UI 里吊销它并删除该文件**。

设置了 `BOOTSTRAP_AWS_ACCOUNT_ID` 后，账号会在启动时自行注册（会校验 STS 连通性；失败只告警、不阻断）。采集器假设的角色只需要 AWS 托管的 `IAMReadOnlyAccess` 策略（`arn:aws:iam::aws:policy/IAMReadOnlyAccess`）——库存路径只调用 `iam:Get*` / `iam:List*`，没有别的。从**同步**页面触发首次同步，然后发布基线即可开始纳管该账号。环境变量见 [.env.example](.env.example)；首次启动引导见 [docs/first-use-admin-login.md](docs/first-use-admin-login.md)。平台从哪里获取 AWS 凭证——实例角色、IRSA、profile 还是 `credential_process`——以及如何在不放置长期密钥的情况下添加账号，见 [docs/aws-credential-setup.md](docs/aws-credential-setup.md)。

## 本地开发（不用 Docker）

前置条件：Go 1.26+、Node.js 20+、PostgreSQL 14+、Redis 6+。

```bash
cp .env.example .env                      # 填写 DATABASE_URL / REDIS_ADDR / AWS 设置
cd frontend && npm install && npm run build && cd ..
go run ./cmd/migrate
go run ./cmd/api                          # sync-worker: go run ./cmd/sync-worker
```

## 用户接入

没有自助注册。在**用户与 token**界面里，`platform_admin` 创建用户、分配角色（`standard_user` / `approval_admin` / `platform_admin`）并签发登录 token——密钥只显示一次。同样的操作也有 CLI：

```bash
go run ./cmd/platform-user <user-id> [display-name] [role]
go run ./cmd/platform-token -user-id <user-id> [-name <label>] [-expires-in 720h]
```

## 工单类型

`CREATE_ROLE` · `CREATE_MANAGED_POLICY` · `CREATE_USER` · `CREATE_GROUP` ·
`ATTACH_USER_POLICY`（挂载 / 卸载）· `UPDATE_ROLE` ·
`UPDATE_MANAGED_POLICY` · `UPDATE_GROUP_INLINE_POLICY` ·
`UPDATE_GROUP_MEMBERSHIP` · `ADOPT_ROLE_INLINE_POLICIES`（把已有内联策略纳入 Terraform 管理）

每张工单渲染成基线仓库账号目录下的一个 Terraform 文件；资源地址稳定，因此更新是就地打补丁，而不是销毁 / 重建。

## CI 集成

平台把分支和 pull request 发布到 GitHub 或 GitLab；具体 plan/apply 由你的流水线完成。两个可选回调用来闭环：

- `POST /api/v1/tickets/:no/apply-result` — `succeeded` 关单并触发同步；`failed` 记录失败及 CI 运行链接（工单详情页显示红色横幅）。
- 漂移上报（`POST /aws/drift-reports`）— CI 的 plan-only 步骤，或 apply 后的 `plan -detailed-exitcode` 归零检查回传结果；上报契约见 `docs/phase4-drift-design.md`。

一份完整可部署的 GitLab 流水线（逐账号 plan/apply 循环、感知 merge commit 的变更检测、基线发布回调、import-vs-destroy 哨兵）见 [`docs/examples/gitlab-ci.example.yml`](docs/examples/gitlab-ci.example.yml)。

不接回调也不影响发布与合并链路，只是关单靠 merge 检测兜底、apply 失败只能在 CI 日志里看到。

**信任边界。** 两个回调都用平台 bearer token 认证——是 token 认证，不是签名。CI runner 要使用它自己的最小权限 token（绝不能用 `platform_admin` token），并保持 API 只在回环地址或反向代理之后。AWS 侧同理：runner 通过 GitHub OIDC 获取短期凭证，不持有任何长期 AWS 密钥；平台自身的身份是只读的。

**带外变更必须立即重新基线化。** 一旦账号进入基线管理，直接在 AWS 控制台做的变更只存在于实时状态里——仓库和 Terraform state 仍保存着上一次基线，下一次 `apply` 会把它改回去。这也包括 CI 执行器角色自身的权限：你为解堵手动加给 runner 的策略，会在下一次 apply 时被清掉，于是每次重试 CI 都变黑。在受管账号上做任何手工控制台/CLI 变更后，在 apply 其它东西**之前**先跑一次全新的基线（同步 → 发布 → 评审 → 合并 → apply）。接入漂移检测后，这类变更会在下一次 plan/库存报告里作为发现浮现，可以从 UI 里确认（重新基线）或回滚，而不用靠人记。

## 已知限制

- 没有密码登录、OIDC/SSO 或自助注册；用户开通是管理员的职责。
- 漂移检测不是由平台定时触发——它比对库存并接受 CI 上报；周期性的 plan 步骤在你的 CI 里。
- 未集成 Terraform Cloud / Atlantis。
- 没有内置限流；如果可从不可信网络访问，请把 API 放到反向代理之后。
- compose 文件固定了容器名（`finops-api`、`finops-postgres` …），所以一台宿主只能跑一套。跑两套需要手工改名字。

## 文档

- [docs/platform-workflow.md](docs/platform-workflow.md) — 端到端工作流与状态机
- [docs/first-use-admin-login.md](docs/first-use-admin-login.md) — 首次启动管理员自举
- [docs/aws-credential-setup.md](docs/aws-credential-setup.md) — 入口凭证 vs 采集凭证、EC2/EKS vs 任意环境、账号接入、排障
- [docs/phase1-design.md](docs/phase1-design.md) — 领域模型与工单状态机
- [docs/phase3-account-baseline-design.md](docs/phase3-account-baseline-design.md) — 基线发布与 CI apply
- [docs/phase4-drift-design.md](docs/phase4-drift-design.md) — 漂移检测与收敛
- [SECURITY.md](SECURITY.md) — 安全与审计模型

## 许可

Apache-2.0。见 [LICENSE](LICENSE)。

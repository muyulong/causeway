# 修复实施方案与验收标准

> 基线：v0.3.0（commit 4d876f9）。范围来自对当前代码的静态审查，
> 不包含 `docs/V2_PLAN.md` 中的新功能（会话录制、-L/-R、服务器分组等）。

## 0. 工作包与文件所有权

并行实施的前提是**同一文件同一时间只有一个执行者**。文件归属如下：

| 工作包 | 负责文件 | 说明 |
| --- | --- | --- |
| WP1 权限与终端鉴权 | `internal/relay/api.go`、`internal/relay/terminal.go`、`internal/relay/static/app.js` | 路由鉴权、终端登录态、密钥推送触发、安装脚本校验、用户名 XSS |
| WP2 密钥生命周期 | `internal/relay/store.go` | 禁用用户密钥不再下发；禁用即踢下线 |
| WP3 隧道健壮性 | `internal/tunnel/mux.go`、`internal/tunnel/mux_test.go`、`internal/relay/tunnel.go`、`cmd/agent/main.go` | 注册 ack 竞态、流表回收、缓冲上限 |
| WP4 部署配置 | `cmd/relay/main.go`、`docs/DEPLOY.md`、`README.md` | `-web-base` 参数、反代部署文档 |
| WP5 测试与回归 | `internal/relay/api_test.go`、`internal/relay/store_test.go` | 依赖 WP1/WP2 落地后执行 |

**全局约束**

- 不修改 `go.mod` / `go.sum`，不执行 `go mod tidy`。
- 不做 git commit / push。
- 每个工作包完成后必须通过 `gofmt -l`（输出为空）、`go vet ./...`、`go build ./...`。
- 工具链：`export PATH=/home/yuyao/.local/go/bin:$PATH CGO_ENABLED=0 GOFLAGS=-buildvcs=false`

---

## WP1 权限与终端鉴权

### 问题

1. 服务器管理路由只挂了 `a.auth`，member 可创建/删除服务器、轮换 token、
   升级 Agent、停用服务器、开关代理、修改默认用户（配合 `NOPASSWD` sudoers 可提权）。
2. Web 终端只接受平台 token，member 账号登录后被 401；且路由未注入用户上下文，
   审计记录的用户为 `?`。
3. 用户密钥增删、用户禁用/删除后不推送 Agent 配置，撤销存在窗口期。
4. 安装脚本下载 Agent 不校验 SHA256（升级脚本已校验）。
5. 用户名未做字符校验，且被拼进前端内联 `onclick`，存在存储型 XSS。

### 变更

1. **路由分级**（`api.go` `Handler()`）：
   - 改为 `a.admin`：`POST /api/servers`、`DELETE /api/servers/{id}`、
     `PUT /api/servers/{id}`、`POST /api/servers/{id}/reconnect`、
     `POST /api/servers/{id}/upgrade`、`GET /api/servers/{id}/install`、
     `GET /api/servers/{id}/users`。
   - 保持 `a.auth`：`GET /api/servers`、`GET /api/servers/{id}/logs`。
2. **抽取鉴权函数**：新增
   `func (a *API) authenticate(token string) (username, role string, ok bool)`，
   平台 token → `("admin","admin",true)`；session token → 查库并校验 `Enabled`。
   `auth` 中间件改为调用它，行为不变。
3. **终端鉴权**（`terminal.go`）：用 `authenticate` 校验 `?token=`，
   接受平台 token 与 session token；在 `upgrader.Upgrade` 之前把
   `r = withUserCtx(r, username, role)`，使 `userOf(r)` 在审计日志中返回真实用户名。
   未授权返回 401。
4. **配置推送**：`handleAddUserKey`、`handleDeleteUserKey`、`handleUpdateUser`
   （`enabled` 或 `role` 变化时）、`handleDeleteUser` 成功后调用
   `a.pushAgentConfigs()`。
5. **安装脚本校验**（`installScript`）：下载 Agent 后追加
   ```bash
   EXPECT=$(curl -fsSL "$WEB/download/agent.sha256" | tr -dc '0-9a-fA-F' | cut -c1-64)
   GOT=$(sha256sum ~/.ops/agent/agent | awk '{print $1}')
   [ "$GOT" = "$EXPECT" ] || { echo "agent hash mismatch"; exit 1; }
   ```
6. **用户名校验与 XSS**：
   - `handleCreateUser` 增加 `nameRe.MatchString(req.Username)` 校验。
   - `app.js` 用户表不再把用户名拼进内联 `onclick`；改用
     `data-id` / `data-name` 属性 + 事件委托。

### 验收标准

- [x] member token 调用上述 7 个管理路由均返回 **403**；
      调用 `GET /api/servers`、`GET /api/servers/{id}/logs` 返回 **200**。
- [x] 平台 token 调用管理路由不被 403 拦截。
- [x] member session token 可建立 WebSocket 终端连接；无效 token 返回 401。
- [x] 终端会话审计日志的 `user` 字段为真实用户名，不再是 `?`。
- [x] 添加/删除用户密钥、禁用用户后，在线 Agent 收到 `server_update` 控制消息。
- [x] 新安装脚本包含 SHA256 校验且校验失败时 `exit 1`。
- [x] 用户名包含 `'`、`"`、`<` 等字符时创建请求返回 400；
      用户表渲染不依赖内联 JS 字符串。
- [x] `gofmt -l` 无输出，`go vet ./...`、`go build ./...` 通过。

---

## WP2 密钥生命周期

### 问题

`Store.AllUserKeys()` 返回全部密钥，不区分用户是否启用。禁用用户后其公钥仍会被
下发给所有 Agent，SSH 直连继续可用。

### 变更

1. `AllUserKeys()` 改为 `JOIN users` 并过滤 `u.enabled = 1`。
2. `SetUserEnabled(id, false)` 同时删除该用户的 `sessions`，使其 Web 登录态立即失效。
3. 保持 `DeleteUser` 现有级联行为（密钥 + 会话）。

### 验收标准

- [x] 用户禁用后，`AllUserKeys()` 不再返回其密钥。
- [x] 用户重新启用后，密钥恢复下发。
- [x] 禁用用户后其 session token 立即失效（`GetSession` 返回错误）。
- [x] `gofmt -l` 无输出，`go vet ./...`、`go build ./...` 通过。

---

## WP3 隧道健壮性

### 问题

1. **注册 ack 竞态**：relay 先 `Register`（启动端口监听）再写 ack；
   此刻若有本地 SSH 连入，`stream_open` 可能先于 ack 到达，Agent 误判并断开。
2. **流表泄漏**：`FrameStreamClose` 只标记远端关闭，流永不从 `m.streams` 删除。
3. **无背压**：`Stream.push` 无上限缓冲，慢消费者可耗尽内存。

### 变更

1. `internal/relay/tunnel.go`：注册流程改为
   **校验 token → 读取 `rec.RelayPort` → 写 ack → `reg.Register()`**。
   `Register` 失败时关闭连接并记录日志。
2. `internal/tunnel/mux.go`：
   - `FrameStreamClose`：`markRemoteClosed()` 后调用 `removeStream(id)`；
     已缓冲数据仍可被本地读者读完（`Read` 仅在缓冲为空时返回 EOF）。
   - 新增 `const maxStreamBuffer = 8 << 20`；`push` 返回 bool，
     超限时 `abort()` + `removeStream()`，避免阻塞 readLoop。
3. `cmd/agent/main.go`：ack 读取改为循环——忽略并回应 `FrameHeartbeat`，
   遇到 `FrameControl` 且 `Type == registered` 才继续；其他帧视为协议错误。
4. `internal/tunnel/mux_test.go`：新增用例
   - 流关闭后 `mux.streams` 不再包含该流；
   - 单流写入超过上限时该流被终止且 mux 仍可服务其他流；
   - 多流并发 echo 正常。

### 验收标准

- [x] 注册 ack 在任何数据帧之前发出；单元/集成测试中先连端口再完成注册不触发断连。
- [x] 关闭 100 条流后 `mux.streams` 长度为 0。
- [x] 单流缓冲超过 8 MiB 时该流被关闭，mux 与其他流不受影响。
- [x] `go test ./internal/tunnel/ -race` 通过。
- [x] `gofmt -l` 无输出，`go vet ./...`、`go build ./...` 通过。

---

## WP4 部署配置

### 问题

`WebBase` 硬编码为 `http://<advertiseHost>:<webPort>`。按 DEPLOY.md 用
`127.0.0.1:8080` + nginx HTTPS 反代时，安装/升级脚本里的 `curl` 指向错误地址。

### 变更

1. `cmd/relay/main.go` 新增 `-web-base` 参数：
   - 为空时保持现有推导逻辑；
   - 非空时去掉尾部 `/` 后直接作为 `APIConfig.WebBase`。
2. `docs/DEPLOY.md`：nginx 反代示例补充 `-web-base https://your.domain`；
   说明不设置该参数时目标机需能直连 `advertise:webPort`。
3. `README.md` 快速开始补充该参数的可选说明。

### 验收标准

- [x] 不传 `-web-base` 时行为与当前一致。
- [x] 传 `-web-base https://x.example/` 时安装脚本中的 `WEB` 为 `https://x.example`。
- [x] 文档中的示例参数与代码 flag 名称一致。
- [x] `gofmt -l` 无输出，`go vet ./...`、`go build ./...` 通过。

---

## WP5 测试与回归

### 变更

1. `internal/relay/store_test.go`：临时库验证 WP2 的三条行为。
2. `internal/relay/api_test.go`：
   - 构造 `Store` + `API`，用 `httptest` 断言 member 对管理路由 403、
     对读路由 200；平台 token 不被 403；
   - 直接单测 `authenticate`：平台 token、有效 session、禁用用户、无效 token。
3. 全量回归：`gofmt -l`、`go vet ./...`、`go test ./... -race`、`go build ./...`。

### 验收标准

- [x] 新增测试全部通过，且不依赖网络与真实 Agent。
- [x] 全量 `go test ./... -race` 通过。
- [x] 回归检查清单（WP1–WP4）逐条勾选完成。

---

## 实施结果（2026-12-04）

五个工作包全部完成，文件所有权未发生交叉覆盖。

### 自动化验证

```bash
export PATH=/home/yuyao/.local/go/bin:$PATH
gofmt -l .                       # 无输出
CGO_ENABLED=0 go vet ./...       # 通过
CGO_ENABLED=0 go build ./...     # 通过
CGO_ENABLED=1 go test ./... -race -count=1
# ok causeway/internal/relay 1.097s
# ok causeway/internal/tunnel 1.090s
```

新增测试 9 个：鉴权 5 个（平台/会话/禁用/权限矩阵/用户名校验）、
存储 2 个（密钥下发、会话失效）、隧道 3 个（远端关闭回收、本地关闭立即回收、
100 流回收、缓冲上限、并发 8 流）。

### 端到端验证

在本机以临时数据目录启动 relay + agent，实际走通：

| 场景 | 结果 |
| --- | --- |
| Agent 注册并上线 | `online=true`，日志 `registered as "srv1"` |
| 经中继端口 SSH | `ssh -p 22101` 执行 `echo` 与 `id -un` 成功 |
| 安装脚本 | 含 `agent.sha256` 下载与 `hash mismatch` 退出分支 |
| member 读服务器 | `GET /api/servers` → 200 |
| member 管理服务器 | `POST /api/servers`、`PUT /api/servers/1` → 403 |
| member Web 终端 | WebSocket 连接成功并执行命令；伪造 token → 401 |
| 终端审计 | `terminal_session user=member3 opened/closed`（不再是 `?`） |
| 密钥变更推送 | 添加密钥后 agent 收到 `server_update`，`users=2` |
| 禁用用户推送 | 禁用后 agent 收到 `server_update`，`users=1` |
| `-web-base` | 安装脚本 `WEB="https://causeway.example"`（尾部 `/` 已去除） |

### 实施中补充的修正

- `Stream.Close()` 成功后立即从路由表移除（`forgetStream`，不 abort），
  避免对端不回 close 帧时主动关闭方的流表项长期滞留；
  已缓冲数据仍可读完再 EOF。
- `FrameStreamOpen` 在 accept 队列满时除 `abort()` 外同时 `removeStream()`，
  消除另一条不可达流表泄漏路径。

### 已知未覆盖

- 直连 SSH 的“哪个平台用户连了哪台机”仍无法审计：SSH 层只做 TCP 透传，
  用户名不在协议内。需要 Agent 侧解析 SSH 用户名或引入连接级标记，单独立项。
- 缓冲区上限为单流 8 MiB，没有全局上限；多流同时卡住时内存上界为
  `8 MiB × 并发流数`。自用规模可接受。

## 非目标（本次不做）

- 会话录制与回放、`-L`/`-R`、服务器分组/可见范围、用户级默认用户。
- 登录限速、TOTP、CA/证书轮换、备份。
- 直连 SSH 的用户级审计（需协议层改造，单独立项）。
- 依赖升级与 `go.mod` 整理。

## 风险与回滚

- 权限收紧会改变 member 的现有能力，属于**预期行为变更**，需在发布说明中注明。
- 注册流程重排后，若 Agent 为旧版本仍可工作（ack 格式未变）。
- 流表回收依赖“关闭帧之后不再有同向数据帧”的 TCP 顺序保证；跨方向互不影响。
- 所有改动可通过 `git checkout -- <file>` 按工作包单独回滚。

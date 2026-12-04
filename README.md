<p align="center">
  <img src="brand/causeway-icon.svg" width="104" alt="Causeway">
</p>

<h1 align="center">Causeway</h1>

<p align="center">
  <strong>自用 SSH 管理平台</strong><br>
  让本地标准 SSH 工具直达堡垒机后面的服务器
</p>

<p align="center">
  <a href="https://github.com/muyulong/causeway/releases"><img src="https://img.shields.io/github/v/release/muyulong/causeway?style=flat-square&color=4c8dff" alt="release"></a>
  <img src="https://img.shields.io/github/go-mod/go-version/muyulong/causeway?style=flat-square&color=00ADD8" alt="go">
  <img src="https://img.shields.io/badge/platform-linux%20amd64%20%7C%20arm64-555?style=flat-square" alt="platform">
  <img src="https://img.shields.io/github/license/muyulong/causeway?style=flat-square&color=3fb950" alt="license">
</p>

<p align="center">
  <img src="docs/screenshots/servers.png" width="880" alt="服务器列表">
</p>

在“目标机只能经堡垒机访问、且禁止用自有用户名直接 SSH 登录”的环境里，
在目标机跑一个 Agent，本地就能用标准 SSH 工具直连，并有一个 Web 控制台。
装好之后，堡垒机、deploy、su 与日常操作彻底无关。

## 特性

- **标准 SSH 工具直连**：`ssh` / `scp` / `sftp` / `rsync` / VS Code Remote / `git+ssh` / `sshfs`
- **Web 控制台**：服务器状态、Web 终端、详情抽屉、明暗主题、移动端
- **审计闭环**：SSH 连接/命令/时长、终端会话、代理访问、管理操作；跨服务器检索与 CSV/JSON 导出
- **多人使用**：管理员/成员、用户公钥集中下发、服务器默认用户（`sudo` 切换）
- **运维**：Agent 在线升级、停用/启用、手动重连、服务端证书到期自动续期
- **反向 SOCKS**：目标机按需借用工作站网络，Web 开关控制，默认关

## 界面

<details>
<summary>审计日志 / 服务器详情</summary>

<p align="center"><img src="docs/screenshots/audit.png" width="880" alt="审计日志"></p>
<p align="center"><img src="docs/screenshots/drawer.png" width="880" alt="服务器详情"></p>
</details>

## 架构

```mermaid
flowchart LR
  L["本地电脑 ssh/scp/rsync/VS Code"] -->|"SSH 22001/22002..."| W["工作站<br>中继 + Web 控制台 + SOCKS 网关"]
  B["浏览器"] -->|"HTTPS"| W
  A1["Agent·私人sshd@服务器1"] -->|"TLS 反向隧道"| W
  A2["Agent·私人sshd@服务器2"] -->|"TLS 反向隧道"| W
```

- **agent**（Go 单文件，目标机上以你的用户运行）：内置 SSH 服务器
  （公钥认证、PTY、exec、SFTP）+ 反向隧道 + 本机 SOCKS5 监听
- **relay**（Go 单文件，工作站在跑）：SSH 端口透传、SOCKS 网关、Web 控制台、SQLite 审计

## 快速开始

### 1. 构建

```bash
make build          # 生成 bin/agent 和 bin/relay
```

### 2. 启动 relay

```bash
./bin/relay \
  -listen 0.0.0.0:9443 \
  -advertise 工作站IP:9443 \
  -data-dir /opt/ssh-relay/data \
  -web-listen 0.0.0.0:8080 \
  -web-token 换成你自己的token \
  -agent-binary /opt/ssh-relay/agent
```

首次启动会生成 CA、服务端证书、Web 终端密钥和 SQLite 数据库。
`-web-token` 不填会每次启动随机生成，建议固定下来。

> 用 HTTPS 反代 Web 控制台时，加 `-web-base https://你的域名`，
> 否则安装命令里的下载地址会指向 `http://advertise:webPort`。

### 3. 添加服务器（一行安装）

控制台 → 添加服务器 → 复制页面给出的**一行命令**，在目标机上执行：

```bash
curl -fsSL 'http://工作站:8080/install/web-01/<TOKEN>' | bash
```

脚本会下载 agent/CA、校验 SHA256、把 Web 终端公钥写入 `~/.ssh/authorized_keys`，
安装 systemd user 服务；没有 user systemd 时回退到 nohup + `@reboot`。
Token 只显示一次，重新生成会轮换 Token。

### 4. 本地 ssh config

```sshconfig
Host srv1
    HostName 工作站IP
    Port 22001
    User 你的用户名
    IdentityFile ~/.ssh/id_ed25519
```

之后 `ssh srv1`、`scp file srv1:~/`、`rsync -av ./ srv1:~/x/` 直接可用。

## 安全

- relay ↔ agent 走 TLS，agent 固定 CA；每台 agent 独立 token，数据库只存哈希
- SSH 中继端口只对你的 IP 开放；SSH 本身仍是公钥认证
- Web 建议用 nginx + HTTPS 反代，配合 `-web-base`
- 服务端证书剩余不足 30 天、SAN 变化或私钥不匹配时自动重签，CA 不变
- 代理默认关、按需开，代理目标全部记审计

## 多人使用

- **登录**：成员用账号密码；平台 token 作为管理员兜底
- **角色**：管理员管理用户/服务器/升级/代理；成员只能连接、开终端、看日志
- **默认用户**：每台服务器可设一个 OS 用户，会话通过 `sudo -u <用户>` 执行；
  目标机需为 Agent 所在账户配置对应 sudoers
- **密钥**：管理员在「用户管理」登记公钥，平台自动下发到所有 Agent
- **审计**：所有 SSH 连接（含命令与时长）、终端、代理、管理操作按用户记录

## 项目结构

```
cmd/agent/             # 目标机端（含 install 子命令）
cmd/relay/             # 工作站端（中继 + Web）
internal/tunnel/       # 帧协议、多路复用、TLS/CA、审计事件
internal/agent/        # 内嵌 SSH 服务、SOCKS5、安装/保活
internal/relay/        # 注册中心、端口透传、SQLite、API、Web
internal/relay/static/ # 前端（xterm.js + 原生 JS/CSS）
brand/                 # Logo / 图标 / 社交预览
docs/screenshots/      # README 界面截图
docs/DEPLOY.md         # 部署与引导指南
docs/V0.5_PLAN.md      # v0.5 审计闭环实施方案
PLAN.md                # 技术计划与实现状态
```

## 开发

```bash
make build
go test ./...
```

本地联调：同一台机器上分别启动 relay 和 agent，`ssh -p 22001 本机` 即可验证整条链路。

## 发布

推送 `v*` 标签即触发 GitHub Actions：自动跑测试、静态编译
`relay-linux-amd64` / `agent-linux-amd64` / `agent-linux-arm64`、
生成 `SHA256SUMS` 并创建 GitHub Release。

## 第三方组件

- [xterm.js](https://xtermjs.org/)（MIT License），位于 `internal/relay/static/vendor/`。
  许可证全文见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

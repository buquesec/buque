# 补阙

按 **发现 → 清洗 → 数据中心 → 分析 → 管理** 组织漏洞全生命周期：资产、扫描任务、清洗入库、工单、基线/白名单、监管台账、画像与报告。

本仓库按 **Apache License 2.0** 开源。从 **2.0.0** 起公开完整可编译源码。详见 [LICENSE](./LICENSE)。第三方组件见 [NOTICE](./NOTICE)。

## 功能概览

- 组织 / 用户 / RBAC 与数据权限
- **完整处置流程**（工单流转、审批、待办、站内信）
- **存量漏洞治理**（扫描入库、手工/Excel、监管通报汇入同一库）
- 监管台账、漏洞白名单、基线
- 去重、复现重开、按规则自动关闭
- 任务门禁、扫描对比、画像与报告
- **AI 研判**（漏洞解读、通报提取；写入须人工确认）

技术设计见 `docs/design/overall-design.md`。  
**当前已实现功能（对照前端菜单）**：[docs/implemented-features.md](./docs/implemented-features.md)。  
产品介绍 PPT：[docs/漏洞管理系统-产品介绍.pptx](./docs/漏洞管理系统-产品介绍.pptx)。  
**使用说明书**：[docs/user-guide.md](./docs/user-guide.md)（Markdown）｜ [docs/补阙-产品使用说明书.docx](./docs/补阙-产品使用说明书.docx)（Word，含截图）。重新生成 Word：`python scripts/gen-user-guide-docx.py`。截图：`VULN_GUIDE_PASSWORD=... python scripts/capture-user-guide-screens.py`（安装包界面把 `VULN_GUIDE_BASE` 设为 `http://127.0.0.1:8080`）。

## 环境要求

- JDK 17、Maven 3.9+
- Node.js 20+
- PostgreSQL 16（可用 Docker）

## 快速启动

### 1. 数据库

```bash
docker compose -f scripts/deploy/docker-compose.yml up -d postgres
```

数据目录默认 `./data/postgres`。Windows 本机若执行 `scripts/deploy/env.ps1`，脚本会把工具与数据放到该脚本里配置的盘符目录（默认可改）。

可复制 [`.env.example`](./.env.example) 为 `.env` 后按需覆盖（`.env` 不要提交）。

### 2. 后端

```bash
cd src/backend
mvn -DskipTests package
cd vuln-platform
# Windows 本机脚本会设置 SPRING_PROFILES_ACTIVE=test
set SPRING_PROFILES_ACTIVE=test
java -jar target/vuln-platform-2.0.0.jar
```

PowerShell 一键（本机已按 `env.ps1` 安装工具时）：

```powershell
cd scripts\deploy
.\install-dev-tools.ps1
.\start-test-env.ps1
.\build-and-run.ps1
```

### 3. 前端

```bash
cd src/frontend
npm install
npm run dev
```

或 `scripts\deploy\start-frontend.ps1`。

| 用途 | 地址 |
|------|------|
| 平台界面 | http://127.0.0.1:5173 |
| API / Swagger | http://127.0.0.1:8080/swagger-ui.html |

演示账号：`admin` / `dev_owner` / `sec_analyst`，初始密码 `Vuln@2026`（首次登录需改密）。仅供本地试用，**生产必须改密并限制网段**。

## 对外发布（完整源码 + 安装包）

外人可以下载 zip，本机只需 **Docker**；也可以从公开仓编译。

```powershell
# 1) 打完整安装包（jar + 前端 + Dockerfile）
.\scripts\publish\pack-release.ps1 -Version 2.0.0

# 2) 导出公开源码到空目录（再单独 git 推到 Gitee）
.\scripts\publish\export-public-source.ps1 -Dest D:\pub\buque
```

解压后 `.\start.ps1` 等价于 `docker compose up -d --build`，浏览器打开 http://127.0.0.1:8080 。

产物在 `release/buque-<版本>.zip`。公开仓用导出目录新建 Git 历史，**不要**把私有仓 `.git` 推上去。排除清单见 `scripts/publish/public-source.list`。

## 目录结构

```
docs/                 需求、设计、使用说明书
src/backend/          Spring Boot 3.2 + Flyway
src/frontend/         Vue 3 + Element Plus
scripts/deploy/       本地/测试环境脚本与 Docker Compose
LICENSE               Apache License 2.0
NOTICE                第三方归属
CONTRIBUTING.md       贡献说明
SECURITY.md           安全披露
CODE_OF_CONDUCT.md    行为准则
```

## 许可证

补阙按 Apache License 2.0 授权。可以下载、修改、部署、再分发。软件按现状提供。

安装包拉起的 PostgreSQL、MinIO、SonarQube 仍按各自协议，见 [NOTICE](./NOTICE)。贡献代码默认按 Apache-2.0 纳入，见 [CONTRIBUTING.md](./CONTRIBUTING.md)。

安全问题请按 [SECURITY.md](./SECURITY.md) 私下报告。  
**安全联系**：<buquesec@163.com>  
**问题反馈或商务合作**微信号：`ChinaSafe_Forever`

## 公开发布前

对外公开仓：https://gitee.com/sea-vessels/main （从 2.0.0 起为完整可编译源码；也可下载该仓发行版安装包）。

步骤与排除清单见 [scripts/publish/README.md](./scripts/publish/README.md)（打 zip、导出公开源码、推 Gitee）。

- 生产环境设置独立的 `VULN_LICENSE_AES_KEY`、`VULN_UPDATE_HMAC_KEY` 和数据库口令；测试配置里的默认口令/口令短语仅供本地。
- 确认未提交 `.env`、`*.lic`、`data/`、客户材料。
- 安全披露以 **buquesec@163.com** 为准。
- 问题反馈或商务合作微信号：`ChinaSafe_Forever`。

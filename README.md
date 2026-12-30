# 补阙

按 **发现 → 清洗 → 数据中心 → 分析 → 管理** 组织漏洞全生命周期：资产、扫描任务、清洗入库、工单、基线/白名单、监管台账、画像与报告。

本仓库按 **Apache License 2.0** 开源。详见 [LICENSE](./LICENSE)。第三方组件见 [NOTICE](./NOTICE)。

## 功能概览

- 组织 / 用户 / RBAC 与数据权限
- 完整处置流程（工单流转、审批、待办、站内信）
- 存量漏洞治理（扫描入库、手工/Excel、监管通报汇入同一库）
- 监管台账、漏洞白名单、基线
- 去重、复现重开、按规则自动关闭
- 任务门禁、扫描对比、画像与报告
- AI 研判（漏洞解读、通报提取；写入须人工确认）

已实现功能见 [docs/implemented-features.md](./docs/implemented-features.md)。  
使用说明见 [docs/user-guide.md](./docs/user-guide.md)。

## 用安装包运行

1. 打开本仓库发行版，下载 `buque-<版本>.zip` 并解压
2. 安装 Docker。Windows 和 macOS 用 Docker Desktop，Linux 安装 Docker Engine 和 Compose 插件
3. Windows 运行 `start.ps1`，Linux 或 macOS 运行 `start.sh`
4. 浏览器打开 http://127.0.0.1:8080

安装包会拉起 PostgreSQL、MinIO、SonarQube。协议见 NOTICE。演示账号仅供本地试用，生产必须改密。

## 从本仓库编译

需要 JDK 17、Maven 3.9+、Node.js 20+、PostgreSQL 16。

```bash
docker compose -f scripts/deploy/docker-compose.yml up -d postgres
```

可复制 [`.env.example`](./.env.example) 为 `.env` 后按需覆盖。`.env` 不要提交。

```bash
cd src/backend
mvn -DskipTests package
cd vuln-platform
java -jar target/vuln-platform-2.0.0.jar
```

```bash
cd src/frontend
npm install
npm run dev
```

| 用途 | 地址 |
|------|------|
| 平台界面 | http://127.0.0.1:5173 |
| API | http://127.0.0.1:8080 |

演示账号仅供本地试用，生产必须改密并限制网段。

打安装包：

```powershell
.\scripts\publish\pack-release.ps1 -Version 2.0.0
```

## 目录

```
docs/                 使用说明、功能清单、对接说明
src/backend/          Spring Boot 3.2 + Flyway
src/frontend/         Vue 3 + Element Plus
scripts/deploy/       本地 PostgreSQL 的 Docker Compose
scripts/publish/      安装包编排与镜像
LICENSE               Apache License 2.0
NOTICE                第三方归属
```

## 许可证

补阙按 Apache License 2.0 授权。可以下载、修改、部署、再分发。软件按现状提供。

安装包拉起的 PostgreSQL、MinIO、SonarQube 仍按各自协议，见 [NOTICE](./NOTICE)。贡献代码默认按 Apache-2.0 纳入，见 [CONTRIBUTING.md](./CONTRIBUTING.md)。

安全问题请按 [SECURITY.md](./SECURITY.md) 私下报告。  
**安全联系**：<buquesec@163.com>

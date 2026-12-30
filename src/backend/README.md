# 后端服务

> 技术栈：**Java 17 + Spring Boot 3.2 + PostgreSQL + Flyway**  
> Phase 1：组织/RBAC 数据权限、工具 Adapter SPI、清洗映射、入库跳过、扫描对比、漏洞画像

## 模块

```
src/backend/
├── pom.xml                 # 父 POM
└── vuln-platform/          # 可运行应用
    └── src/main/java/com/vuln/platform/
        ├── discovery/      # ToolAdapter SPI（sonarqube / mock）
        ├── domain/         # 实体
        ├── repository/     # JPA
        ├── service/        # 入库、清洗、同步、画像、数据权限
        └── web/            # REST API
```

## 已实现 API

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/v1/system/me` | 当前用户与数据范围（`X-User-Id` / `X-Username`） |
| GET | `/api/v1/system/org-units` | 组织树列表 |
| GET | `/api/v1/system/users` | 用户列表 |
| GET | `/api/v1/system/roles` | 角色列表 |
| GET | `/api/v1/assets/projects` | 项目资产 |
| GET | `/api/v1/assets/app-systems` | 应用系统 |
| GET | `/api/v1/assets/app-subsystems` | 系统模块 |
| GET | `/api/v1/tool-types` | 工具类型 |
| GET | `/api/v1/tool-instances` | 工具实例 |
| POST | `/api/v1/sync/pull` | Adapter 拉取 → 清洗 → 数据中心入库 |
| GET | `/api/v1/vulnerabilities` | 漏洞列表（按角色数据权限过滤） |
| GET | `/api/v1/vulnerabilities/{id}` | 漏洞详情（越权 404） |
| GET | `/api/v1/ingest-skip-rules` | 入库跳过规则 |
| GET | `/api/v1/scan-tasks` | 扫描任务列表 |
| POST | `/api/v1/scan-tasks/{id}/findings` | 批量入库（含跳过逻辑） |
| GET | `/api/v1/scan-tasks/compare` | 双层扫描对比 |
| GET | `/api/v1/posture/overview` | 漏洞态势（数据范围汇总） |
| GET | `/api/v1/security-profiles/{scope}/{id}/overview` | 漏洞画像概览 |
| GET | `/api/v1/security-profiles/{scope}/{id}/trends` | 漏洞画像趋势 |
| GET | `/api/v1/security-profiles/{scope}/{id}/pending-vulns` | 待处置列表 |

Swagger UI：`http://127.0.0.1:8080/swagger-ui.html`

## 本地构建（全部落在 D 盘）

| 路径 | 用途 |
|------|------|
| `D:\dev-tools\` | JDK 17、Maven、便携 PostgreSQL |
| `D:\vuln-mgmt-data\m2\` | Maven 本地仓库 |
| `D:\vuln-mgmt-data\pgsql\` | PostgreSQL 数据与日志 |
| `D:\vuln-mgmt-data\tmp\` | 临时目录 |

```powershell
cd scripts\deploy
.\install-dev-tools.ps1    # JDK/Maven → D:\dev-tools
.\start-test-env.ps1       # PostgreSQL → D:\vuln-mgmt-data
.\build-and-run.ps1        # 编译并启动 API :8080
```

演示账号（请求头）：

| Header | 用户 | 数据范围 |
|--------|------|----------|
| `X-Username: admin` | 平台管理员 | 全部 |
| `X-Username: dev_owner` | 应用负责人 | 手机银行（APP_SYSTEM=1） |
| `X-Username: sec_analyst` | 系统模块负责人 | 转账模块（APP_SUBSYSTEM=1） |

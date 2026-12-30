# 脚本

## 部署与测试环境（D 盘）

所有开发工具与中间件数据默认放在 **D 盘**，避免占用 C 盘：

| 路径 | 用途 |
|------|------|
| `D:\dev-tools\` | JDK 17、Maven、便携 PostgreSQL（安装包） |
| `D:\vuln-mgmt-data\m2\` | Maven 本地仓库（依赖不写 C 盘） |
| `D:\vuln-mgmt-data\pgsql\` | 便携 PostgreSQL 数据目录 |
| `D:\vuln-mgmt-data\tmp\` | 临时文件 |
| `D:\vuln-mgmt-data\postgres` 等 | Docker 数据卷（可选） |

### 快速启动

```powershell
cd scripts\deploy

# 1. 安装 JDK/Maven 到 D 盘
.\install-dev-tools.ps1

# 2. 启动 PostgreSQL（需已安装 Docker Desktop）
.\start-test-env.ps1

# 3. 编译并启动后端 API
.\build-and-run.ps1

# 4. 启动可运行前端（Vue）
.\start-frontend.ps1
```

平台入口：**http://127.0.0.1:5173**（对接 API :8080）

### 验证

```powershell
curl http://127.0.0.1:8080/actuator/health
curl "http://127.0.0.1:8080/api/v1/scan-tasks/compare?base=1&target=2&view=both"
curl http://127.0.0.1:8080/api/v1/security-profiles/APP_SYSTEM/1/overview
```

### 完整中间件栈

```powershell
.\start-test-env.ps1 -Profile full   # 额外启动 Redis、RabbitMQ、Elasticsearch
```

## 其他脚本

| 脚本 | 说明 |
|------|------|
| `.\start-frontend.ps1` | 启动 Vue 前端 :5173 |
| `.\start-ui-prototype.ps1` | （可选）旧 HTML 原型 :8765 |
| `..\publish\pack-release.ps1` | 打完整功能安装包（含 Docker 镜像构建） |
| `..\publish\export-public-source.ps1` | 导出给公开仓的完整可编译源码（按排除清单） |

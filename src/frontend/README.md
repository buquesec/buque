# 前端应用（可运行）

> 技术栈：**Vue 3 + TypeScript + Vite + Element Plus + Pinia + Axios**  
> 对接后端：`http://127.0.0.1:8080`（开发代理 `/api`）

## 启动

先确保后端 API 已启动，再执行：

```powershell
cd scripts\deploy
.\start-frontend.ps1
```

浏览器打开：**http://127.0.0.1:5173**

默认会进入登录页。演示账号：`admin` / `dev_owner` / `sec_analyst`，初始密码：`Vuln@2026`。

改密入口：登录后右上角头像菜单 → **账号与改密**，或侧栏「系统管理 → 账号与改密」。

本机 npm 缓存目录由 `scripts/deploy/env.ps1` 里的数据根目录决定（不要把盘符写进业务代码）。

## 功能页面

| 模块 | 路由 | 说明 |
|------|------|------|
| 漏洞中心 | `/vulnerabilities` | 列表/详情，按 `X-Username` 数据权限过滤 |
| 资产库 | `/assets/*` | 项目、应用系统、系统模块 |
| 漏洞发现 | `/discovery/*` | 扫描任务、对比、工具同步 |
| 漏洞画像 | `/profiles/security` | 概览/趋势/待处置 |
| 系统管理 | `/system/*` | 组织、人员、角色 |

顶栏可切换演示用户：`admin` / `dev_owner` / `sec_analyst`。

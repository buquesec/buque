# 对外发布（完整源码 + 安装包）

公开仓：https://gitee.com/sea-vessels/main （Git：`https://gitee.com/sea-vessels/main.git`）

从 **2.0.0** 起，公开仓放完整可编译源码。外人可以按 README 编译，也可以下载 Releases zip，用 Docker 起库和应用。

许可是 **Apache License 2.0**。Gitee 上可勾开源软件，简介写 Apache-2.0。

安装包捆绑的独立服务仍按各自协议：PostgreSQL 用 PostgreSQL License，MinIO 社区版用 GNU AGPL-3.0，SonarQube Community 用 GNU LGPL-3.0（捆绑分析器另有 SSALv1）。见 NOTICE。

## 1. 打完整安装包

本机已能 `mvn`、`npm`、Docker Desktop 时：

```powershell
cd <本仓库根目录>
.\scripts\publish\pack-release.ps1 -Version 2.0.0
```

产物：`release/buque-2.0.0.zip`（内含 jar、前端、Dockerfile、compose、LICENSE、NOTICE）。解压后 `.\start.ps1`，浏览器 http://127.0.0.1:8080 。

不要把 `release/` 提交进 Git（已在 `.gitignore`）。

## 2. 导出公开源码

先建一个**空目录**（不要用本仓拷贝 `.git`）：

```powershell
.\scripts\publish\export-public-source.ps1 -Dest D:\pub\buque
```

排除清单：`public-source.list`。会去掉 `.git`、`.env`、运行数据、测试报告和截图、设计/需求草稿、第三方产品研究摘录、售前预览图、本机 `scripts/deploy/env.ps1`、售前 PPT，以及全部 `.py` 辅助脚本。

导出后用仓库自己的 `README.md`、`CONTRIBUTING.md`，不再用「部分源码」那两份覆盖。若公开仓仍要单独封面，可再拷 `PUBLIC_README.md`。

## 3. 推到 Gitee

1. 公开仓继续用 `sea-vessels/main`。LICENSE 用导出目录里已有的 Apache-2.0。
2. 仓库简介示例：`补阙漏洞管理平台 · 完整源码 · Apache-2.0`
3. 在空目录推送。公开仓用新历史，不要把私有仓 `.git` 带过去：

```powershell
cd D:\pub\buque
git init
git add .
git commit -m "Publish BuQue 2.0.0 source under Apache-2.0."
git remote add origin https://gitee.com/sea-vessels/main.git
git branch -M master
git push -u origin master
```

4. 发行版：上传 `release/buque-2.0.0.zip`，说明里写清 Docker、演示账号仅本地。
5. 安全披露以邮箱 **buquesec@163.com** 为主。

## 不要公开

- 本私有仓的 `.git` 历史
- `.env`、`*.lic`、`data/`、客户通报原文、带真实资产的截图
- 测试报告 `docs/releases/*-test-report.md` 和对应截图目录
- 设计文档 `docs/design`、需求草稿 `docs/requirements`
- 第三方产品研究 `docs/research`、售前预览 `docs/presales-preview`
- 生成说明书、PPT、发行版用的 `.py` 辅助脚本
- 本机盘符脚本 `scripts/deploy/env.ps1`

## 私有仓

完整开发历史放在私有远程 `private`。发版或需要同步时：

```powershell
.\scripts\publish\sync-private.ps1
```

不要把本仓库的 `origin` 指到 `sea-vessels/main`。

## 以后改排除清单

只改 `public-source.list`，再重新导出到空目录。

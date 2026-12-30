# 参与贡献

感谢你愿意改进本项目。提交代码即表示同意以仓库 [LICENSE](./LICENSE)（Apache License 2.0）授权。

请同时遵守 [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)。安全问题走 [SECURITY.md](./SECURITY.md)，不要开公开 Issue。

## 开发

1. Fork / 克隆后按 README 启动 Postgres、后端、前端。
2. 后端：`src/backend`，Java 17，Flyway 迁移放在 `vuln-platform/src/main/resources/db/migration`。
3. 前端：`src/frontend`，不要提交 `node_modules/`、`dist/`、`target/`。
4. 不要提交授权文件（`*.lic`）、本机数据目录、`.env`、API Key，或与本仓库无关的客户材料。
5. 不要写死个人机器盘符；本机路径用环境变量（见 `.env.example` 与 `scripts/deploy/env.ps1`）。

## Pull Request

- 说明改了什么、为什么，以及如何验证。
- 保持改动范围小；不要顺手格式化无关文件。
- 新增配置项请写默认值，避免写死本机盘符路径。
- 使用说明书有界面变化时，请同步 `docs/user-guide.md`（需要 Word 时运行 `python scripts/gen-user-guide-docx.py`，产物为 `docs/补阙-产品使用说明书.docx`）。

## 行为

请尊重其他贡献者。不接受骚扰、歧视或公开他人未披露的安全漏洞。

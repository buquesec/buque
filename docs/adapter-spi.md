# 扫描工具 Adapter SPI

本文件说明如何扩展扫描工具对接。完整源码从 2.0.0 起在公开仓。

实现 `com.vuln.platform.discovery.ToolAdapter`，以 Spring `@Component` 注册，并实现：

- `adapterCode()`：工具编码，与「工具实例」里的类型对应
- `validateConnection`：试连接
- `pull`：按 API 拉取发现；或覆盖 `parseFile` / `parseWebhook`

`AdapterCapability` 描述该工具预置的接口能力（路径、是否允许改查询参数），界面「接口能力」页只读展示。

各厂商 Adapter 实现见同目录下的 `*Adapter.java`。

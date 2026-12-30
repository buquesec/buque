# ADR-0003: 可扩展工具对接架构

## 状态

已接受

## 背景

客户已购安全工具种类不一（SAST、SCA、IAST、MAST 等），集成方式各异（API、Webhook、文件）。平台需按客户环境弹性对接，工具类型与集成方式须后台可配置，不能为每个厂商硬编码。

## 决策

采用 **三层模型 + 适配器插件**：

1. **工具类型（Tool Type）**：SAST/SCA/IAST/MAST 等，管理后台 CRUD
2. **集成方式（Integration Method）**：API_PULL/WEBHOOK/FILE_IMPORT/CICD/MANUAL，管理后台 CRUD + 参数模板
3. **工具实例（Tool Instance）**：具体厂商工具 + 类型 + 方式 + 连接参数 + 字段映射 + Adapter

**Adapter 实现：**

- Java 接口 `ToolAdapter`，Spring 注入注册
- 预置常用工具 Adapter；客户定制工具按接口扩展
- 实例配置存 DB，映射规则 JSON 存储，后台 UI 编辑

**与客户已购工具的关系：**

- 客户仅启用已购工具对应的实例
- 新工具对接 = 配置实例（有预置 Adapter）或开发 Adapter 后配置

## 后果

**正面：**

- 多客户部署同一平台，按已购工具灵活启用
- 新工具类型/集成方式可后台扩展
- 统一漏洞模型，下游分析/处置逻辑与工具无关

**负面：**

- Adapter 开发有一定工作量
- 字段映射配置不当可能导致数据质量问题

**缓解：**

- 提供连接测试与试导入
- 预置 **SonarQube、Fortify、Checkmarx** 三款 SAST Adapter（详见 tool-integration.md §10）
- 详见 `docs/requirements/tool-integration.md`

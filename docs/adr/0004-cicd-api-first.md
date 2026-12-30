# ADR-0004: CI/CD 集成采用 API 优先策略

## 状态

已接受

## 背景

CI/CD 集成需支持 Jenkins、GitLab CI、GitHub Actions 等多种流水线，但客户环境差异大。若平台内置各 CI 产品插件，维护成本高且难以覆盖「其他/自研」场景。用户明确：**通过接口对接**，复杂业务流程**后续定制化开发**。

## 决策

1. **平台标准交付 Open API + Webhook 接口层**，不绑定特定 CI/CD 产品
2. **门禁策略**在平台后台配置，通过 `/open/gate/check` 等 API 暴露
3. **流水线侧**（Jenkinsfile、`.gitlab-ci.yml`、脚本）负责调用平台 API
4. **Jenkins Plugin、GitLab Template、复杂审批编排**等归入**定制化开发**，不在标准产品范围
5. 提供 OpenAPI 文档与 Token 管理，作为稳定集成面

## 后果

**正面：**

- CI/CD 平台无关，一套 API 适配所有客户
- 平台核心与 DevOps 生态解耦，升级维护简单
- 定制需求在 API 之上扩展，不侵入核心

**负面：**

- 客户初次对接需编写 Pipeline 脚本（或购买定制实施）
- 无「开箱即用」的 Jenkins 插件

**缓解：**

- 提供 API 文档、示例脚本（curl / Pipeline snippet）
- 按需交付 Jenkins/GitLab 封装库作为定制项目

## 关联文档

- `docs/requirements/cicd-integration.md`

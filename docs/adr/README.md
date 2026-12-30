# 架构决策记录 (ADR)

Architecture Decision Records — 记录项目中重要的技术选型与架构决策。

## 格式

每条 ADR 一个文件，命名：`NNNN-简短标题.md`

```markdown
# ADR-NNNN: 标题

## 状态
提议 / 已接受 / 已废弃 / 已替代

## 背景
（为什么需要做这个决策）

## 决策
（我们决定做什么）

## 后果
（正面与负面影响）
```

## 决策清单

| 编号 | 标题 | 状态 | 日期 |
|------|------|------|------|
| [0001](./0001-scale-and-performance-constraints.md) | 千万级数据与 100 并发约束 | 已接受（08-06 修订） | 2026-06-12 |
| [0002](./0002-java-rabbitmq-stack.md) | 后端 Java + RabbitMQ 技术选型 | 已接受（08-06 修订） | 2026-06-12 |
| [0003](./0003-extensible-tool-integration.md) | 可扩展工具对接架构 | 已接受 | 2026-06-12 |
| [0004](./0004-cicd-api-first.md) | CI/CD 集成 API 优先策略 | 已接受 | 2026-06-12 |
| [0005](./0005-five-stage-pipeline.md) | 五阶段业务链路架构 | 已接受 | 2026-06-12 |

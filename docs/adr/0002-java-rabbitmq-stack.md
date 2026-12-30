# ADR-0002: 后端 Java + RabbitMQ 技术选型

## 状态

已接受（**2026-08-06 修订**）

## 背景

漏洞管理系统需支持千万级数据、100 并发、多源接入、CI/CD 集成与异步任务处理。需确定后端语言与消息队列。

## 决策

1. **后端：Java + Spring Boot**（**已落地**）
   - Spring Boot 3.x + Spring Web + Spring Data JPA
   - 会话鉴权（当前实现）；LDAP/SSO 为规划能力
   - 单体模块 `vuln-platform`

2. **消息队列：RabbitMQ**（**架构目标，运行时未接入**）
   - 规划用途：大批量扫描结果异步入库、ES 同步、报表、通知
   - 当前：同步 API 路径完成核心业务闭环

3. **工程分期**：需求范围完整规划；MQ/ES 等按 PRD §9 / overall 规模化阶段落地

## 关联组件

| 组件 | 状态 |
|------|------|
| PostgreSQL | **已定且已落地** |
| Vue 3 + Element Plus | **已定且已落地** |
| Elasticsearch / Redis | 架构目标 |
| RabbitMQ | 架构目标 |

## 后果

**正面：** 与企业 Java 栈一致；可先交付处置闭环，再补异步与搜索。

**负面：** 无 MQ 时超大批量写入与峰值削峰能力受限。

**缓解：** 开发环境单节点；规模化阶段引入 Spring AMQP + Consumer。

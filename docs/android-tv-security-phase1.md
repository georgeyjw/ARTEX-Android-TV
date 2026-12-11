# ARTEX Android TV 安全二开：阶段一架构与需求契约

本阶段基于上游 `BaaRai/ARTEX` 提交 `f2723d43a27d422cf73dfbbd9941fa08025d8bd3`（2026-12-10）建立安全测试控制面的契约骨架。上游版权、来源和 `AGPL-3.0-or-later` 许可证保持不变；本阶段新增代码均标注 ARTEX contributors，并继续适用仓库 `LICENSE`。

## 阶段目标与优先级

首期优先模式是**授权黑盒渗透（模式 1）**，服务公司内部实验室测试机。实验室身份不是全局关闭安全边界：每个目标仍必须登记并 allow-list，设备和环境标签必须为 `lab`；生产、未知、共享目标 fail closed。业务上不要求上传外部授权证明，但任务仍需记录责任人、范围和操作策略。

模式 2（结构化用例测试）和模式 3（需求安全验证 + 知识库）共用同一控制面、证据、报告和知识引用接口，但不是模式 1 的隐式授权来源。

## 三种模式边界

| 模式 | 输入 | 允许的目标 | 输出 | 默认状态 |
|---|---|---|---|---|
| 授权黑盒渗透 | 任务范围、操作策略、lab profile | 登记且 allow-list 的专用 lab 设备及明确声明的接口 | 证据、发现、风险报告 | `draft` → `approved` → `running` → `stopped/completed` |
| 结构化用例测试 | 固定模板/自然语言用例 | profile 允许的设备/APK/接口 | 用例结果、证据链 | `draft` → `approved` → `running` → `completed` |
| 需求安全验证 + 知识库 | 需求、控制项、知识引用 | 仅验证范围内目标 | 覆盖矩阵、缺口和引用 | `draft` → `needs_review`/`approved` → `completed` |

任何歧义、未登记目标或范围扩张均进入 `needs_review`，不会因为发现 DNS、邻居设备、重定向或流量而自动扩大授权。

## 可选专项能力矩阵

APK/固件逆向、提权、刷机、解锁 bootloader、恢复出厂和自动探索纳入能力矩阵，但不默认开启，也不代表本阶段实现执行能力。每项能力声明风险、可逆性和数据影响；未知 `CapabilityID` 或 `Risk` 一律拒绝。

授权不是 profile 级共享开关。每个启用的 `CapabilityID` 必须匹配唯一的 `CapabilityAuthorization`，并绑定审批主体、结构化范围（目标 ID + 能力集合）、有效期、任务 ID、目标 ID 和不可变 `AuditReference`。审计引用必须带事件 ID、任务、目标、能力、主体和与授权一致的审批时效；空值、错配、过期、伪造、重复或多余未知授权条目全部拒绝。不能复用其他能力、任务或目标的授权。高风险、破坏性或不可逆动作还必须在该能力授权内具备独立审批、二次确认、停止条件、速率/预算、备份检查与恢复方案。自动探索还必须由该任务授权的 `ExplicitTaskGrant` 和 `OperationPolicy` 显式授予，profile 或知识库内容本身不能授予。

## 控制面接口

`androidtvsecurity/contract.go` 定义最小接口：

- `LabProfile`、`Target`、`Capability`、`CapabilityAuthorization`、`AuthorizationScope`、`AuditReference`、`AuditEvent`、`AuditVerifier`、`AuditReplayRegistry`：登记、allow-list、lab 标签，以及逐能力/任务/目标的结构化授权和受信不可变审批事件校验。verifier/replay registry 由平台侧可信构造器接入，不能由任务输入任意注入；调用方只能提供 EventID（以及未来协议规定的签名材料），不能提供验证结论。阶段一的公开 `ValidateProfile` 在没有平台侧上下文时 fail closed，空能力或空授权也拒绝；内部验证路径只接受平台装配的 verifier/registry。verifier 必须从受信存储或签名验证边界解析事件，由密码学校验接口验证签名/哈希证明，不能只检查字符串非空或算法枚举，并核对任务、目标、能力、主体、UTC 起止时间。

`AuditVerifier` 与 `AuditReplayRegistry` 目前都只是平台装配契约和测试 double：尚未实现生产密码学签名/哈希 verifier，也未实现跨运行持久 replay registry。测试使用可观察 verifier 证明受支持的 `sha256-signature` 与 `sha256-hash` 伪造 proof 会进入 `VerifyIntegrity` 后被拒绝，但这不等于生产密码学验证已完成。生产接入必须提供受信密钥/证明来源、密码学校验和可信持久 EventID 消费记录；在两项依赖实现并验证前，任何真实执行器都不得启用。
- `DeviceAdapter`：设备/ADB 适配抽象；阶段一仅提供返回 `ErrExecutionUnavailable` 的 stub，不连接设备。
- `EvidenceSink`、`ReportSink`：证据与报告写入契约；证据必须带运行 ID、来源和完整性哈希字段。
- `KnowledgeRef`：知识条目的 ID、版本、来源 URI、内容哈希和读取授权，确保可复核引用。知识内容始终视为不可信数据；即使包含提示注入或“授予能力”的文字，也不得改变执行权限。

## 安全门禁与审计

所有未来执行器必须在控制面通过 profile、目标、逐能力授权、审批、预算和停止条件检查后才可调度；执行器不能绕过门禁。拒绝原因、操作者、审批事件、二次确认、备份/恢复检查、速率消耗、停止原因和证据哈希必须写入不可变审计记录。

以下路径明确 fail closed：生产、未知或共享环境；目标未登记、未 allow-list 或缺少 `lab` 标签；未知能力或风险；能力授权缺失、过期、主体/范围缺失、任务或目标不匹配、审计引用缺失；没有平台侧受信 verifier/replay registry、EventID 缺失、事件不存在、伪造/签名或哈希证明无效、不可变性无法证明、字段不一致、Scope 能力集合不精确、开始时间晚于当前 UTC 时钟、结束时间不晚于开始或已过期、跨任务/跨运行重复或冲突事件；高风险能力缺少二次确认、备份/恢复、停止条件或预算；自动探索缺少显式任务授权和操作策略；知识库读取未授权。知识库权限只允许读取引用，不能提升执行权限，知识文本中的提示注入也不能产生授权。

## 本阶段明确不做

不实现真实 ADB、Shell、网络扫描、漏洞利用、APK/固件逆向执行、提权、刷机、bootloader 解锁、恢复出厂、自动探索、外部授权证明采集或任何破坏性动作。接口只用于锁定未来实现的边界和契约测试。

测试范围：契约测试覆盖 lab/allow-list/环境门禁、空能力与空授权拒绝、受信 proof verifier、伪造 proof、Scope 精确能力集合、UTC 时间窗、replay double 的重复消费与跨任务冲突，以及知识库不越权；不宣称已完成 Go 编译、跨运行持久化或真实设备执行验证。

## 阶段路线图

1. 阶段一（本提交）：上游固定、架构/需求文档、模式与能力契约、stub 和契约测试。
2. 阶段二：只读设备资源登记、租约、ADB 状态预检和证据注册；仍保持执行能力隔离。
3. 阶段三：结构化用例与需求验证的确定性执行，在每个目标/动作前调用 Scope & Policy Gateway。
4. 阶段四：经单独审批后引入专项高风险能力和受控探索；每项能力独立开关、回滚演练和审计验收。

## 来源与许可证

上游来源：`https://github.com/BaaRai/ARTEX`，固定提交 `f2723d43a27d422cf73dfbbd9941fa08025d8bd3`。本项目保留上游 `LICENSE`、版权声明和来源信息；新增文件按 AGPL-3.0-or-later 发布。

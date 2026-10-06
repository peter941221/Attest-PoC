Zro-Attest 完整请求级观察器方案
日期：2026-10-06
状态：推荐方案，待实施

1. 目标与非目标

目标是让独立观察器能够回答一个严格问题：

“对于 request_id 对应的一次请求，从边界开始到响应结束，观察器是否覆盖了约定范围内的事件，并能证明没有丢失或错配？”

这不是要证明宿主绝对诚实，也不是要证明 GPU 内存、交换空间、崩溃转储、备份或恶意 root（最高权限管理员）不存在残留。
这些属于更高等级的信任根问题，不能由一个普通用户态 observer（观察器）伪装解决。

2. 推荐架构

推荐采用“受控启动 + Linux audit/eBPF 事件源 + 独立 collector + 完整性封装”的单机单租户方案。

```text
Client
  |
  v
Gateway ---- request_id / request_digest ----+
  |                                           |
  v                                           v
Inference worker                         Collector
  |                                           |
  +---- response_digest ----------------------+
                                              |
                                              v
                                      Coverage envelope
                                              |
                                              v
                                      SP1 policy verifier
                                              |
                              complete=true 或 BLOCKED_OBSERVER
```

request_id 是一次请求的唯一编号；collector 是与推理服务分离的采集进程；coverage envelope（覆盖封装）是把边界、事件摘要、丢失状态和响应绑定放在一起的不可变记录。

推荐优先级：

1. Linux audit 或 eBPF 作为事件源，strace 只保留为诊断和回归工具。
2. 推理服务由 collector 启动并托管，避免依赖 ptrace 附加到一个无关父进程。
3. 首期只支持单 worker、单租户、非 streaming（非流式）请求。
4. collector 默认只记录元数据和哈希，不记录请求正文、响应正文或 syscall payload（系统调用载荷）。

3. 完整性契约

只有同时满足以下条件，provider 才可以返回 complete=true：

```text
BEGIN(request_id, request_digest)
        |
        v
  event sequence  -- no gaps / no overflow / expected pid set
        |
        v
END(request_id, response_digest)
        |
        v
  verifier checks boundary + coverage + policy + binding
```

最小字段：

- observer_version：观察器协议版本。
- request_id：请求唯一编号。
- request_digest：请求绑定摘要。
- response_digest：响应绑定摘要。
- tracee_pid_set：被观察进程及其受控子进程集合。
- monotonic_start/end：单调时钟边界，避免墙上时钟回拨。
- sequence_start/end：事件序号起止值。
- dropped_events：内核 buffer（缓冲区）溢出、读取失败或解析失败数量。
- coverage_scope：明确支持的事件范围，不允许用模糊的“全部行为”。
- counters：协议要求的六个策略计数/标志。
- complete：只能由独立完整性检查计算，不接受业务代码直接声明。

4. 事件范围

首期不要声称“观察所有行为”，而是定义可验证的 scope（范围）：

```text
scope = linux-request-v1

covered:
  process birth/exit within owned pid tree
  file open/write/rename/unlink metadata
  connect/bind/listen/accept metadata
  explicit sensitive-log marker channel
  request and response boundary binding

not covered:
  arbitrary kernel memory
  GPU VRAM residue
  swap/crash dump/backup retention
  hostile root administrator
  side channels and compromised hardware
```

任何未覆盖项都必须进入 coverage_scope 或 completeness failure，不能默认为零。

5. 分阶段实施

Phase 1 - Observer contract

把当前 `ObservedCompletion` 扩展为版本化 coverage envelope；加入事件序号、pid 集合、边界时钟、丢失原因和 scope。完成标志是 malformed、missing、replayed、out-of-scope 输入均被拒绝。

Phase 2 - Controlled process ownership

由 observer 启动 inference worker，并为每个请求生成独立 request_id。禁止通过模糊 marker 推断边界。完成标志是 worker 子进程树可枚举，退出和异常都有终止记录。

Phase 3 - Linux event source

先实现 audit 或 eBPF 的只读 metadata collector；使用 ring buffer（环形缓冲区）溢出计数和 collector heartbeat（心跳）检测丢失。完成标志是 safe、disk、network、logging、child、timeout、collector-stop 七类测试可重复区分。

Phase 4 - Binding and strict integration

collector 输出只进入独立 verifier；service 不能自行补零或改写 counters。完成标志是 complete=true 的 envelope 可以被 SP1 绑定验证，任何边界错配都阻止响应释放。

Phase 5 - Failure and adversarial tests

注入 collector crash、buffer overflow、worker fork、trace rotation、clock anomaly、response substitution 和 request replay。完成标志是所有不确定状态都进入 BLOCKED_OBSERVER，而不是 POLICY_PASS。

6. 为什么不直接把 strace 升级为生产方案

strace 是 syscall tracing（系统调用跟踪）工具，适合确认“某个受控子进程确实调用了某类系统调用”。它不天然提供高吞吐、低丢失、可信请求边界、完整子进程树和 GPU/内存可见性。

因此当前 `audit_harness/strace_provider.py` 必须继续保持 `complete=false`。它的正确定位是诊断探针和回归证据，不是严格授权器。

7. 风险与回滚

- eBPF/audit 权限或内核版本不满足时，回退到诊断模式，严格服务保持 503/BLOCKED_OBSERVER。
- collector 性能影响未测量前，不扩大到多 worker 或 streaming。
- 新协议字段先向后兼容读取，但 complete=true 只允许新版本 envelope。
- 任何不能解释的事件缺口都按 fail closed（失败即关闭）处理。

8. 实施完成定义

只有下面四项全部成立，才允许讨论解除 observer blocker：

1. 独立 collector 能在请求级别证明 begin/end 和 response binding。
2. 事件源有明确覆盖范围、丢失检测和容量上限。
3. 七类正负/故障测试在 Linux 上稳定通过。
4. 严格 service、SP1 guest 和 proxy verifier 对同一个 envelope 使用一致的版本化语义。

在此之前，当前系统的“协议验证通过”仍只代表 supplied audit input（已提供审计输入）满足策略，不代表真实世界已被完整观察。

9. Phase 1 实施状态

已实现 `CoverageEnvelope`（覆盖封装）和严格校验：版本、request_id、tracee PID 集合、单调时间边界、事件序列、丢失原因和 coverage scope 都必须通过验证。
旧的 `ObservedCompletion` 构造参数顺序保持兼容，但没有 envelope 的旧观察结果不能再进入 complete=true 授权路径。
当前 strace provider 生成诊断 envelope，但明确携带 `request_scope_unproven`；受控 trace 存在时会记录实际 PID 集合，但仍保持 `complete=false`。

10. Phase 2/3 实施状态

受控 strace runner 现在从 `-ff` trace 文件名提取被跟踪 PID 集合，并记录单调时间起止和事件序列长度；这证明了“由本次 runner 启动的进程树”这一诊断边界，但尚未证明所有内核事件都可见。
`audit_harness/event_source.py` 和 `scripts/check_linux_event_sources.py` 提供 Linux audit/eBPF（内核事件源）可用性探针。探针只读检查工具和 tracefs（内核跟踪文件系统），不激活规则、不修改权限；权限不足会返回 unavailable，不会抛出未分类异常；可用性通过不等于已经完成采集。

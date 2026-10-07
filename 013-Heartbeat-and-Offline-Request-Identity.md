013. 最终请求边界与客户交易身份检查
日期：2026-10-07

1. 结果

功能结果是好的，生产验收仍不通过。最新版本在 Machine2 真实加载 eBPF，15/15 场景和 20/20 重复边界通过；最新 collector 指纹绑定的真实 SP1 prove/verify 和三类篡改检查通过。012 是前一轮 14 场景的历史证据；本轮以 013 JSON 为准，不覆盖旧记录。

最新证据：013-Machine2-Heartbeat-Boundary-Matrix.json、013-SP1-Coverage-Binding.json、013-Diagnostic-Protocol-Checks.json、013-Local-Verification.json。基础用途、部署和客户离线操作见 012-Syscall-Returns-and-Customer-Verification.md。

2. 心跳的两个根因修复

心跳（heartbeat）是 Gateway 定期告诉 collector“请求还在进行”的消息，类似值班期间定期报平安。RPC（Remote Procedure Call，向另一个程序发送命令并等它回复）在同一条 Unix 连接上依次交换帧。

之前正常推理完成时会取消心跳任务。如果心跳已发出，但回复未读完，后面的 END 可能读到前一条回复。这不是业务违规，却会造成观察失败。现在正常结束只通知停止周期发送；正在进行的有界交换必须读完，再发送 END。等待间隔可被停止通知立即唤醒，不给短请求硬加一秒延迟。用户取消或异常仍关闭连接，使未完成观察失效。

```text
业务完成
   |
   v
停止新的 heartbeat
   |
   v
若已有 heartbeat RPC --> 完整读取它的回复
   |
   v
END --> 排空 / 完整性验证 --> 证明
```

另一个问题是“迟到心跳洗掉超时”。此前仅在 END 比较最后一次心跳，如果中间已断联超过五秒，结束前补一个新心跳可能让最终比较看不见中断。现在每次心跳也检查上一次间隔，超时原因一旦出现就保留，后续新心跳不能清除它。

真实 slow-recovered 场景先停六秒，再补心跳，最终仍是 OBSERVATION_UNKNOWN；丢失计数为零，拒绝原因明确为 heartbeat_timeout，而不是把完整事件流和心跳异常混为一谈。

证据：tests/test_heartbeat_boundary.py；observer_collector 的 renewed_heartbeat_does_not_erase_previous_timeout 测试；013 原生 JSON 的 slow-recovered 场景。新 Rust 组件测试合计 18 项。

3. 客户的原始交易身份

一次性挑战（nonce）是客户发请求时生成并保留的随机值，用来区分两次正文完全相同的请求。它类似取件码：不能让包裹自己报一个码，就断言这是客户刚才下的订单。

离线 verifier 新增必需参数 --expected-nonce，由客户从原始请求保留。它必须与 proof 中绑定的 nonce 一致，然后用于重算 request commitment（请求内容指纹）。不能从证据包抄 nonce 来自证当前交易。新负面测试确认：相同请求/响应正文、原本有效的证据，如果对应另一个客户挑战，也必须拒绝。

离线（offline）表示无需供应商在线 API，不表示证明无限期可用于放行新响应。当前 fresh-response 授权窗口最多 300 秒；过期后的历史密码学检查与新响应放行不是同一件事，长期审计需要单独的归档和时间信任设计。

发布签名也一样：必须使用客户预先固定的公钥指纹，而不是包内自报公钥。完整说明及所有 CLI 参数见 012。

4. 真实主机和性能证据

源路径：/home/peter/zro-attest-lab/012-20261007-160902。
root-owned 发布路径记录在原生 JSON。仅 CAP_BPF/CAP_PERFMON，worker 四组 capabilities 均为零。实验及 baseline 两个服务都已停止为 inactive，共享锁已释放。未改变共享 GPU、Pearl、swap 或内核权限。

collector：sha256:82524c274bfd0d6bfe8a116d0f11448c14771661dbef953d6c2c0e1e9543977f
BPF：sha256:6b7b7287cad5e24db6bb89a391baf9f1cf51f7454b580a519210dba96c682e46
SP1 guest：sha256:23fde27ac020c6b787c291b69b0605a76dcb29df3153f006b1146c35d7fb1b21

轻量样本重新测量：同一固定 GET 输入、30 次预热、200 次有效串行请求、两个 Unix socket、两组均无 proof。报告正确标记 measured；200 个 envelope 完整、零丢失/溢出，collector VmHWM 为 38,387,712 字节（约 36.61MiB，进程至今峰值驻留内存）。CPU 按一个逻辑 CPU 计，不按全机 32 核稀释。

```text
+-----------+------------+---------------+---------------+--------------+
| benchmark | shape      | before (ms)   | after (ms)    | delta        |
+-----------+------------+---------------+---------------+--------------+
| p50       | GET /safe  | 1.757312      | 32.694764     | +1760.50%    |
| p95       | GET /safe  | 1.857896      | 33.372334     | +1696.24%    |
| p99       | GET /safe  | 1.898675      | 33.826795     | +1681.60%    |
+-----------+------------+---------------+---------------+--------------+
```

平均 collector CPU 为 7.9619%，仍超过 5%；p99 增量仍超过 10%。因此是 FAIL。它是元数据测试 worker，不是模型，不能被改标为真实模型性能通过。性能数据包含 RPC、进程归属和边界屏障；没有单独测量 BPF 指令的 CPU 成本。

5. 本地和诊断检查

Windows Python 最终套件 143 项，139 通过、4 项因 Linux-only 功能跳过；同一套代码在 WSL2 运行 143 项全部通过，包含真实 Unix socket 协议与 strace 诊断测试。WSL2 单元检查依然不是生产内核 attach 验收。

Rust observer 18 项和 proof-types 4 项通过，格式检查、compileall 和 diff 空白检查通过。Docker 0.5.0 真实检查通过：UID=100、root 文件系统写入失败、tmpfs 写入成功、无 capabilities/egress/swap/core，内存/PID 有界。

一键 PoC ACCEPTANCE: PASS 和真实诊断协议 PROTOCOL_ACCEPTANCE: PASS 也通过。完整 PoC 命令当时包含 141 个测试；之后新增的心跳/nonce 回归由最终 143 项套件独立覆盖。诊断协议原始结果仍是 BLOCKED_OBSERVER，因为它证明的是受控审计输入，不是完整现场观察。没有给 strict verifier 添加绕过 coverage 的开关来恢复旧诊断工具。

真实诊断 SP1 prove=41.175 秒，verify=17.728 秒；这些是本地 WSL2 CPU 诊断路径，不是 Machine2 模型端到端性能。

6. 生产为什么仍被阻塞

缺少受控真实模型命令和环境、客户请求集与测试窗口、完整真实 HTTP/SP1 故障矩阵、强制 BPF ring saturation、正式发布签名和客户独立环境验证。当前模型/runtime 指纹在组件 proof 中仍是测试占位值。

签名及 SP1 不能证明恶意宿主没有伪造观察输入，也不能证明 GPU、swap、dump、备份、外部日志或侧信道已经清除。collector 检测违规并拒绝响应，不是撤销已发生写入的工具。这些边界保持不变。

没有新的架构选项需要选择。剩余是环境输入和尚未通过的验收；不输出 IMPLEMENTATION_COMPLETE 或 PRODUCTION_ACCEPTANCE: PASS。

7. Next steps

1) 提供 collector 管理的真实模型命令和所需环境，验证返回内容确实来自受观察 worker。客户获得的是同一请求/响应的完整观察与真实证明，完成标准是实际 strict HTTP/SP1 全矩阵通过，不是元数据替身通过。

2) 使用客户请求集测量相同输入序列，分别报告 collector 增量和含 proof 的端到端时间。客户获得真实延迟/资源成本；完成标准为预设性能门槛、零丢失和有界队列，失败继续保持 diagnostic。

3) 正式密钥只在发布环境使用，客户在独立环境验签、固定自己的 nonce/模型/runtime 指纹、检查完整发布物和所有篡改场景。客户获得不依赖供应商在线 API 的验证结论；与前两项同一版本全部通过后才能允许生产 PASS。

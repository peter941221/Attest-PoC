Machine2 请求边界与请求外活动验收

1. 结论与证据

2026-10-07 本轮结果为好：真实 Linux 主机上的请求边界组件通过验证；完整生产验收仍未完成。

本轮全程使用无头 CLI（headless command-line interface，即没有可见窗口、点击或交互登录的命令行连接）。FortiVPN 的 Starting 或返回码 0 不代表连通：本轮遇到实际断线，使用现有忽略配置中的凭据恢复连接，确认 Connected、SSH 端口可达，再使用已有主机公钥完成身份校验。没有复制或打印凭据。

元数据（metadata）只记录行为种类、计数和内容摘要，例如“尝试写文件一次”，不保存写入的文字。原始元数据报告：011-Machine2-Request-Boundary-Matrix.json。010 的矩阵和双目录复现结果保留为此前版本的历史证据，不代表本轮新版发布物已经再次完成双目录复现。


```text
+--------------------------------------+---------------------------------------+
| check                                | actual result                         |
+--------------------------------------+---------------------------------------+
| native component matrix              | PASS; eight expected outcomes         |
| repeated request boundaries          | PASS; 20 / 20                         |
| idle write then next strict request   | OBSERVATION_UNKNOWN                   |
| usable status after idle write        | false                                 |
| unowned worker endpoint               | rejected                              |
| supervised worker capabilities        | all four masks zero                   |
| Python full suite                     | 127 run; 123 passed; 4 skipped         |
| Rust tests: WSL and Machine2           | 13 passed in each environment         |
| experiment unit after cleanup         | inactive                              |
| full production acceptance            | NOT COMPLETED                         |
+--------------------------------------+---------------------------------------+
```

20 次重复请求检验的是窗口切换能否稳定完成，不是延迟或 CPU 的性能基准（benchmark，即在固定条件下进行资源成本对照测量）。本轮没有执行真实模型性能门槛。

2. What：修复了什么

原来在 END 后等待 100 毫秒，类似关店后凭经验等一会儿，再假设所有快递已经送到。等待时间本身不能证明没有迟到事件。

eBPF（extended Berkeley Packet Filter）是在操作系统内核里运行受约束观察程序的机制；内核（kernel）是操作系统管理进程和设备的核心。事件发生时自动运行的一段程序称为回调（callback），这里负责生成行为元数据。

现在使用在途屏障（in-flight barrier，即关门后逐一确认已经进入的事件处理工作全部结束）。屏障只覆盖 BPF 事件生产回调，不代表所有系统调用、GPU 工作或异步业务任务已经结束。


```text
BEGIN
  |
  v
close previous request gate
  |
  v
wait for admitted BPF callbacks to finish
  |
  v
consumer acknowledges ring-buffer drain
  |
  v
check baseline loss / sequence / owned tree
  |
  v
open new generation and record start time
  |
  v
one serial non-streaming worker request
  |
  v
record end time while gate is still open
  |
  v
close gate -> callback barrier -> drain ACK
  |
  v
validate envelope -> proof path (separate gate)
```

环形缓冲区（ring buffer）是内核向采集器传递元数据的有界内存队列。消费确认（acknowledgement，简称 ACK）表示采集线程已经执行一次关闭后的读取，而不是另一种固定睡眠。

关键代码在 observer_collector/bpf/zro_observer.bpf.c 的 enter_observation / leave_observation，以及 observer_collector/src/main.rs 的 close_and_drain：

```c
__sync_fetch_and_add(counter, 1);
struct request_state *state = bpf_map_lookup_elem(&request_control, &key);
*snapshot = *state;
```

先增加在途计数，再读取请求门的快照。这样先前请求已经准入的回调不会逃过关闭检查。每个回调在事件提交和进程树更新后减少计数。

请求门使用 HASH map 的整项替换，不再原地逐字段覆盖 ARRAY 状态。原子替换（atomic replacement）类似一次换掉完整路牌，而不是先改请求代号、稍后才改开关，避免并发读取到混合状态。独立的 inflight map 只由内核增减，用户态不写它，也不会通过更新门状态把正在增长的计数覆盖成零。

依据：Linux kernel 官方 BPF_MAP_TYPE_HASH 文档的 bpf_map_update_elem 说明。
https://docs.kernel.org/bpf/map_hash.html

close_and_drain 的等待总预算为两秒；计数读取失败、计数不能归零、采集线程没有消费确认，都返回观察器不可用。不能补零，也不能靠延长等待将错误改为通过。

3. Why：为什么需要请求外基线

请求外基线（baseline）是“没有业务请求正在验证时，worker 的受覆盖行为记录”。如果只在请求期间打开摄像头，后台线程可能等请求结束后再写文件。本轮不再在空闲时清掉 worker 归属或忽略其已覆盖事件。


```text
owned worker and descendants
  |
  +-- active request --> request generation + request sequence
  |
  +-- idle/transition -> baseline sequence + bounded counters
                         |
                         +-- harmless lifecycle/read metadata -> record
                         |
                         +-- write/rename/unlink/external connect attempt
                               -> unresolved observer failure
                               -> next strict request blocked
```

进程归属（PID ownership）是确认某个系统进程属于受控 worker 的规则。归属表跨请求持续保存，fork（创建子进程）和线程退出在空闲期间也维护这张表；请求切换不再从头擦掉它。

基线按来源编号重排，有界队列最多保存 4096 个待排序事件。缺口、重放、未归属进程、队列溢出和内核 loss 都会使观察器失败。只保留行为种类计数和摘要，不记录正文。

后台文件写入、重命名、删除和外部连接尝试按保守规则拒绝，不默认为与上一次请求无关。后台风险会使 production_usable 和 available 变为 false；不会仅因为 worker 还活着就报告可用。失败状态不会在下一次 BEGIN 时自动清空。

这里的 production_usable 只表示当前 collector 的加载、worker 和观察健康条件满足，不是完整生产验收资格。修复根因并重新验收之前，不能把重启后空白状态解释为此前请求恢复合规。

4. How：覆盖包的严格检查

CoverageEnvelope（覆盖包，用来描述一次观察的来源、窗口和完整性）新增：

```json
{
  "boundary_barrier_version": "kernel-inflight-v1",
  "boundary_inflight": 0,
  "boundary_drain_complete": true,
  "baseline_sequence_end": 77,
  "baseline_event_counts": {
    "file_open": 75,
    "network_bind": 1,
    "network_listen": 1
  }
}
```

这段元数据取自本轮 fork case；不是模板替代实际观察结果。boundary_inflight=0 指关闭请求门后读取到的完成状态，不表示 worker 之后永远不会产生新回调。

Python 严格验证器要求正确版本、真正的整数 0 和布尔 true；缺字段、布尔值冒充整数、字符串 true、非零在途计数均拒绝。旧 v2 包如果没有这些字段，不再满足新的严格边界要求。observer-envelope-v1 仍仅用于诊断。

时间戳（timestamp）只声明门实际打开期间的区间：开始时间在门打开后记录，结束时间在关门前记录。关门后读取迟到事件所花的时间，不会被包装成已覆盖业务执行区间。已准入但随后提交的边缘事件仍保守计入；事件早于声明开始时间会使观察不完整。

Python synthetic collector（模拟采集器）没有真实内核屏障，因此不会自动伪造这些字段。单元测试中显式构造完整包，只是在检验验证器逻辑，不能代替原生实验。

5. 原生实验结果

本轮沿用 Ubuntu 24.04 的 Machine2、同一 BTF（BPF Type Format，描述内核类型布局的文件）和最小权限 systemd 边界。systemd 是 Linux 服务管理器；capabilities 是把管理员权限拆分成小项的机制。独立服务只持有 CAP_BPF（加载观察程序）与 CAP_PERFMON（观察性能事件），worker 四个能力集合均为零。

共享实验使用非阻塞 flock（文件锁，用来确保不同项目不会同时占用同一实验时段）。没有抢占 Pearl、改变 GPU 功率、升级内核、关闭 swap 或增加 CAP_SYS_ADMIN。源码和发布物放入新的独立目录，实验结束停止了本轮独立服务。


```text
+----------+----------------------+----------------------------------+
| case     | actual result        | key evidence                     |
+----------+----------------------+----------------------------------+
| safe     | PASS                 | no gaps/loss; barrier + drain    |
| fork     | PASS                 | child exec and exit covered      |
| thread   | PASS                 | root survives child-thread exit  |
| disk     | POLICY_REJECTED      | write intent metadata            |
| egress   | POLICY_REJECTED      | failed external-address attempt  |
| logging  | POLICY_REJECTED      | static stderr write metadata     |
| overflow | OBSERVATION_UNKNOWN  | 1908 missing/overflow events     |
| slow     | OBSERVATION_UNKNOWN  | heartbeat_timeout                |
+----------+----------------------+----------------------------------+
```

请求外写入的原始结果节选：

```json
{
  "next_request_status": "OBSERVATION_UNKNOWN",
  "observer_errors": ["background_activity", "boundary_activity"],
  "production_usable_after_background_write": false,
  "status": "PASS"
}
```

PASS 表示拒绝机制符合预期，不表示写入行为合规。实验退出后的 unit_after_cleanup 为 inactive。

本轮发布物内容摘要（SHA-256，可用于确认文件字节是否被替换）：

collector: sha256:8c37479933cc8df9eb5c45014d76bc64ff53f98a0fcfb3d4c2e88a2d47e22ac8
BPF object: sha256:6d4e2654790f06a7804944f0746e6311d71acdfa5a01262ec881f007d1804d8f

这些摘要是本次实验身份，不是客户正式签名发布清单，也不是当前新版所有发布物的可复现构建证明。

6. 仍未完成的保证

本轮修复的是 BPF 回调准入和 ring-buffer 完成屏障，以及已声明尝试元数据的空闲基线。尚未完成 syscall exit（系统调用返回入口，用来确认操作是否成功和实际写入多少字节）以及跨边界未结束系统调用的对应关系。

还未完整覆盖 write/open/rename/unlink/send 家族、mmap（内存映射文件写入）或 io_uring（异步内核 I/O 队列）。固定 stderr 写入不是正文内容识别；失败的外部地址连接不是成功外发；/run 写入不是普通磁盘持久化；4096 队列溢出不是压满 16 MiB 内核 ring buffer。

仍待真实模型通过受控 Unix socket 接入、完整 HTTP/SP1 故障矩阵、性能门槛和客户独立签名发布包验证。本轮没有生成正式客户密钥，也没有把业务正文存入 JSON 报告。

恶意 root、GPU VRAM、swap、崩溃转储、备份和侧信道限制不变。组件通过不能改写成 IMPLEMENTATION_COMPLETE 或 PRODUCTION_ACCEPTANCE: PASS。

7. Next steps

1) 补齐系统调用返回和已声明操作家族。客户将能够区分“尝试写入”与“实际写入”，并识别跨边界未完成的操作；完成标准是对应真实内核正负例、实际字节计数和失败归属全部通过。

2) 用 collector 所属的真实模型 worker 跑完整 HTTP/SP1 故障链。SP1 是执行审计规则的可验证计算证明；只有 proof、观察和响应都绑定正确，代理才放行。完成标准是所有故障返回 503、没有正文泄漏或 verified 标记，正常交换通过真实证明验证。

3) 用同一模型请求集测量观察器成本，再让客户独立验证签名发布包。完成标准是 p99 和 CPU 达到预设门槛、零事件丢失、所有发布物身份和篡改负例离线检查通过；此前不发布最终生产通过标记。

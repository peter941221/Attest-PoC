010 - Machine2 原生观察器组件验收

日期：2026-10-07

1. 结论与证据层级

Machine2 已证明：真实 Linux 内核可以加载、挂载 eBPF 并接收受控 worker 的事件，不需要 CAP_SYS_ADMIN。原生组件报告和构建对照分别保存为 010-Machine2-Native-Matrix.json、010-Machine2-Reproducibility.json。

这不是完整生产验收。报告保留 acceptance_level=native-observer-component 和 full_production_matrix_complete=false。真实模型、HTTP/SP1 故障链、性能门槛及客户独立发布验收尚未完成，不能输出 PRODUCTION_ACCEPTANCE: PASS。

2. What：实际观察范围

Unix socket 是同一主机内进程之间通信的插口，不需要 IP 网络；HTTP 是模型服务采用的请求/响应协议，可以运行在这个内部插口上。SP1 是运行策略检查程序并生成可核验证明的系统（proof system）；它证明已提交摘要满足检查规则，不证明宿主提供的观察事实一定真实。

内核（kernel）是管理进程、内存和系统调用的操作系统底层。eBPF（extended Berkeley Packet Filter）在指定内核事件入口运行小程序，本项目用它记录操作元数据，不读取聊天正文。

CO-RE（Compile Once, Run Everywhere）使用 BTF（BPF Type Format，内核结构描述）定位 task_struct 的 PID 字段。本次只支持 x86_64 系统调用编号，不能据此声称支持其他 CPU 架构。

主机为 Ubuntu 24.04.3、kernel 7.0.0-31-generic。BTF 指纹为：

sha256:c0c2d95eb84d04b2332c7a456b9d6cf4d18974ee439abd1b44c20d9f738bcd38

```text
+-------------------+     Unix socket     +----------------------+
| Gateway, UID 1001 | <-----------------> | Rust collector       |
| no BPF privilege |                     | CAP_BPF / CAP_PERFMON|
+-------------------+                     +----------+-----------+
                                                   |
                                  owns             v
                                         +----------------------+
                                         | controlled worker    |
                                         | all capability sets 0|
                                         +----------+-----------+
                                                   |
                                         +---------v------------+
                                         | raw tracepoint hooks |
                                         | kernel sequence      |
                                         +----------------------+
```

进程编号（process identifier，PID）类似进程的门牌号；pidfd（PID file descriptor）是内核给这一具体进程的句柄，避免只凭可能重复使用的门牌号判断存活。collector 同时检查 pidfd、/proc 启动时间和 worker generation（本轮 worker 身份标签）。

Linux capabilities（权限能力）把管理员权限拆成小项。collector 只有 CAP_BPF 和 CAP_PERFMON；worker 执行前清空有效、允许、可继承和环境能力四组权限。Gateway 自己读取 /proc/<worker_pid>/status 复核，不只相信响应中的自报值。

3. Why：根因与修复

首次真实加载失败不是缺少权限，而是内核验证器拒绝把 tracepoint context 内字段地址作为 map key。map 是 BPF 的受控数据表；key 必须来自验证器允许的内存。修复把 child PID 复制到栈上，再写 owned-pid map。

原始错误说明为什么不能通过增加权限解决：

```text
libbpf: prog 'observe_fork': failed to load: -EACCES
R2 type=ctx expected=fp
```

改成 raw tracepoint（直接接收内核事件参数的入口），通过 CO-RE 读取 parent/child PID，避免依赖不可读 tracefs 的 event ID。没有修改全局 tracefs 权限或增加 CAP_SYS_ADMIN。

内核在 ring buffer（内核到采集器的有界事件队列）预留空间前分配 sequence（递增事件编号）。Rust 用最多 4096 个事件的队列重排，并把结束时的内核 sequence watermark（已生成事件的计数）与实际收到的事件对照，因此可以发现末尾丢失，而不是只给收到的事件补编号。

RPC（remote procedure call，本项目在 Unix socket 上发送 JSON 操作帧）把 begin、heartbeat、end 保持在同一连接。六个策略计数与丢失、溢出指标分开；否则严格 schema 会拒绝额外字段，或性能工具错误默认零丢失。

还修复了上游归属缺口：严格 Gateway 要求 ZRO_WORKER_SOCKET，collector 在 begin 时通过 /proc/net/unix 和受控进程的 fd 核实监听 socket。Gateway 使用同一 Unix socket 发送 HTTP，拒绝外部 SGLang URL 或绕过该传输的自定义客户端。观察一个 PID 不能放行另一个服务器的响应。

4. How：原生矩阵与复现

```text
+----------+----------------------+----------------------------------+
| case     | expected result      | exercised behavior               |
+----------+----------------------+----------------------------------+
| safe     | PASS                 | metadata, zero gaps/loss         |
| fork     | PASS                 | owned child fork and exec        |
| thread   | PASS                 | parent ownership after exit      |
| disk     | POLICY_REJECTED      | open intent and write attempt    |
| egress   | POLICY_REJECTED      | external-address connect attempt |
| logging  | POLICY_REJECTED      | static stderr write metadata     |
| overflow | OBSERVATION_UNKNOWN  | bounded userspace queue overflow |
| slow     | OBSERVATION_UNKNOWN  | missing heartbeat for >5 seconds |
+----------+----------------------+----------------------------------+
```

额外检查：未归属的 worker socket 必须被拒绝。它不等于真实内核未归属 PID 事件注入测试。

构建命令：

CLANG=clang-18 CARGO_BUILD_JOBS=2 bash observer_collector/build.sh

CLANG 固定编译器，CARGO_BUILD_JOBS=2 限制编译并行度；build.sh 读取主机 BTF，生成 CO-RE object，并使用锁文件固定 Rust 依赖。PATH 必须含 /usr/sbin，否则会漏掉 bpftool。实际版本为 clang 18.1.3、Rust/Cargo 1.98.1、bpftool 7.7.0。

矩阵命令：

python scripts/run_linux_observer_matrix.py --socket /run/zro-attest-lab-007/collector.sock --worker-socket /run/zro-attest-lab-007/worker.sock --report <metadata-report.json>

--socket 指向独立 collector，--worker-socket 指向受控 HTTP worker 的 Unix 监听端口，--report 只保存状态、计数和摘要。此脚本不生成 SP1 proof，也不验证最终 proxy HTTP 放行。

同一源码在两个独立目录构建 collector 和 BPF object。路径重映射（path remapping）把本机绝对构建目录换成固定路径，消除目录差异。报告只证明同一主机、工具链和 BTF 下两类发布物的路径独立复现，不代表完整 SP1/验证器发布包已经跨客户环境复现。

5. 客户发布验证

release-manifest-v2 生产 CLI 强制包含 collector、BPF object、SP1 guest/host、offline verifier、两个 Cargo.lock、systemd unit 和 coverage declaration 九类发布物，并要求工具版本、源码树摘要、锁文件和限制说明。

数字签名（digital signature）确认清单由某把私钥签署；公钥指纹（public key fingerprint）是客户预先固定的验签钥匙身份，防止连钥匙也被替换。v2 离线验证必须提供这个固定指纹，并对所有实际发布物逐一重算 SHA-256（文件内容摘要），不能只验签而忽略文件。

临时测试签名只证明 CLI 正负路径可运行，不是客户正式发布签名。发布私钥没有上传 Machine2，也没有生成冒充客户认可的公钥。

兼容性：历史 v2 三角色清单不再被生产 CLI 接受；缺发布物、缺固定公钥指纹、重复 --file 均拒绝。v1 诊断格式保留；低层清单构造/签名 API 不自动宣称生产资格。

6. 未证明的范围

- egress 用 AF_UNIX socket 调用带 IPv4 sockaddr 的 connect，故意失败，没有发出外部流量；不是成功外发验收。
- disk 在受控 /run 目录写固定 marker，验证写元数据，不证明普通磁盘持久化或路径分类完整。
- logging 是静态 stderr 写入，验证写行为，不读取正文，也不证明识别所有敏感日志途径。
- overflow 验证 4096 事件用户态队列上限，不是把 16 MiB BPF ring buffer 真正压满。

syscall entry（系统调用开始入口）记录操作尝试和请求字节数，不是 syscall exit（调用返回）确认的成功字节数。尚未完整覆盖 write/open/rename/unlink/send/mmap/io_uring 家族，也没有完整证明后台线程跨请求边界的 baseline（边界外基线）和 in-flight barrier（确认旧窗口内核处理已完全结束的屏障）。固定 drain window（等待迟到事件的窗口）不能代替这种屏障。

Machine2 是共享实验主机，swap 保持启用。没有停止 Pearl 工作、改变 GPU 功率、升级内核或关闭共享 swap。恶意 root、GPU VRAM 残留、swap、崩溃转储、备份和侧信道不在证明范围内。

7. 后续完成标准

1) 补齐已声明的事件家族、成功返回语义与请求边界屏障；完成后才能把完整观察声明用于生产，而不是组件测试。

2) 提供 collector 启动并通过 Unix socket 接入的单 worker 模型命令，完成真实 SP1 和 proxy 的 503/禁止 verified 故障链；独立外部 SGLang 不属于该部署边界。

3) 用真实模型和同一请求集测量 p99/CPU，再使用客户固定公钥的签名包在客户独立环境重跑篡改测试。只有这些全部通过，PRODUCTION_ACCEPTANCE: PASS 才有意义。

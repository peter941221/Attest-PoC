012. 受控观察器 v0.5：真实系统调用与客户验证
日期：2026-10-07

本文件记录 012 阶段。后续心跳边界、客户 nonce 和最终 15 场景结果见 013-Heartbeat-and-Offline-Request-Identity.md；旧实验数据保留原样。

1. 结论

功能结果是好的；生产结论仍是不通过，不能交付为生产候选版。

Machine2 的真实 eBPF 组件矩阵有 14/14 个预期结果，20/20 次重复请求边界通过。真实 SP1 证明和验证通过；覆盖包被修改后，即使重新计算外层摘要，原证明仍被拒绝。

轻量 HTTP 样本的性能结果不好：p99 从 1.904324ms 增加到 33.885182ms，平均 collector CPU 为单个逻辑 CPU 的 8.2332%，两项均不满足门槛。该 worker 只是元数据测试程序，不是真实模型，不能把这个结果改写成模型性能结论，也不能用人为延时掩盖增量。

证据：012-Machine2-Syscall-Matrix.json、012-SP1-Coverage-Binding.json。较早的 010、011 文档和 JSON 是历史版本证据，不替代本次结果。

```text
+------------------------------------+-------------------------------+
| 验收项                             | 结果                          |
+------------------------------------+-------------------------------+
| 真实 BPF load/attach 和事件读取     | PASS                          |
| 14 个组件场景 / 20 次重复边界       | PASS / PASS                   |
| 内核 entry/return 与字节数          | PASS                          |
| 真实 SP1 覆盖包绑定                 | PASS                          |
| 同输入轻量样本性能                  | FAIL                          |
| collector-owned 真实模型 HTTP/SP1  | BLOCKED                       |
| 正式客户签名 / 独立客户离线验收     | BLOCKED                       |
| PRODUCTION_ACCEPTANCE              | BLOCKED，不是 PASS             |
+------------------------------------+-------------------------------+
```

2. What：现在观察什么

系统调用（system call）是程序请求操作系统代办事情的入口。例如 write 是请操作系统写数据，sendmsg 是请它向另一端发送数据。一次调用有“开始尝试”和“返回结果”两部分，不能把请求写 100 字节当成实际写成 100 字节。

返回值（return value）说明操作系统实际完成多少。write 返回 5 表示写成 5 字节；返回负数表示失败。本版本用操作编号（operation ID，同一调用两端共用的编号）连接开始与返回，记录真实成功字节数，不读取被写的数据。

文件描述符（file descriptor，程序打开文件或连接后拿到的小整数）不等于磁盘文件。CO-RE（Compile Once, Run Everywhere，利用目标内核类型信息定位结构字段）读取描述符的元数据，区分普通/块文件、Unix socket、Internet socket、丢弃设备、管道及未知类型。

Unix socket 是同一台机器上两个程序的本地通信通道。worker 返回响应也会“写”，但这不是普通文件写入。未知目标的写入不能被当作安全；stderr 是标准错误输出通道，本实验把写入它作为日志标记，不检查文字是否敏感。

```text
worker 调用 write / sendmsg
        |
        v
描述符分类 + 内核 operation ID + generation
        |
        +--> 普通文件尝试 --> 保守策略拒绝
        +--> 本地 Unix IPC --> 单独统计通信字节
        +--> Internet 发送 --> 网络策略计数
        +--> 未知 / 不支持 --> 观察不完整，拒绝
        |
        v
sys_exit 返回值 --> 成功 / 失败 / 实际字节数
```

支持入口包括 write/writev、pwrite64/pwritev/pwritev2、open/creat/openat/openat2、rename/renameat/renameat2、unlink/unlinkat、connect/bind/listen/accept/accept4、sendto/sendmsg，以及原有进程树事件。

共享可写文件 mmap、sendfile/splice/tee/vmsplice、sendmmsg、copy_file_range 和 io_uring setup/enter 被明确作为不支持的变更行为拒绝。本版本不是所有 Linux 系统调用的完整审计器；未列出的路径不能被宣传成已覆盖。GPU、驱动异步任务也不因 syscall 返回而被证明完成。

不采集请求/响应正文，不读取 syscall payload，不保存原始文件路径。请求/响应摘要由受控 Gateway 提供；本系统没有在内核里读取正文并独立识别请求内容。

3. Why：为什么边界和失败检查重要

generation（代际编号）区分不同请求及 worker 生命周期，类似不同班次的工单编号。sequence（事件序号）由内核在申请 ring buffer 空间之前分配；ring buffer 是内核把事件交给 collector 的有界队列。如果申请失败，序号缺口和 loss counter（丢失计数器）让错误可见，而不是默认为“没发生事情”。

请求屏障（request barrier）先关闭准入窗口，再等待内核观察回调完成和消费者明确确认排空。它不是 sleep 一段时间后猜测已经读完。kernel-inflight-v2 同时检查跨边界的未完成风险调用；BEGIN 也拒绝未完成的空闲风险调用。

PID ownership（进程归属）由 collector 启动 worker，并通过 pidfd、进程启动时间和子树维护身份。pidfd 是操作系统提供的进程句柄，可减少“旧 PID 被复用成另一个进程”的误认。Gateway 不能自报 root_pid，也不能把未归属的外部 SGLang 返回内容配到这个 worker 的证据上。

任何 gap、重复、代际错误、返回配对错误、未知描述符、丢失或超时都拒绝当前请求。空闲基线出现风险活动，会让观察器健康失效并拒绝后续请求，不能在 BEGIN 时擦掉不确定性。

证据入口：observer_collector/bpf/zro_observer.bpf.c、observer_collector/src/main.rs、audit_harness/provider.py、audit_harness/rpc_provider.py。Rust 的 17 个测试包含部分写入、失败写入、Unix IPC、返回错配及跨边界异常。

4. 客户为什么能检查覆盖包没有被换掉

摘要（digest）是内容的固定长度指纹。单独给一份摘要还不够：别人可以替换内容并重新算一个摘要。

v0.5 增加 coverage_commitment（覆盖包承诺，即整份覆盖元数据的内容指纹）。SP1 的 public commitment（公开承诺，即证明验证后能确认的公开值）同时承诺这个指纹和 audit_digest。它相当于把覆盖包指纹也放进证明封条，而不只是放在封条外的纸条上。

```text
CoverageEnvelope 整份元数据
         |
         v
coverage_commitment
         |
         +--> audit_digest
         |
         v
SP1 guest 的 public commitment
         |
         v
客户重算覆盖包/策略摘要 + 验证原 SP1 proof
         |
         v
任意替换，包含“替换后重算摘要”，必须失败
```

Python 的类型编码会区分整数、浮点数、布尔值等，避免不同类型碰巧被当成同一内容。客户还会从覆盖包重新推导六项策略字段，并检查 worker 身份、边界、事件完整性和受信任 collector 指纹；不是只看 proof_status=ready。

真实检查使用 Machine2 生成的完整 v2 envelope，WSL2 负责 SP1 CPU proving。WSL2 在这里没有承担内核观察验收。模型和 runtime 指纹使用明确的测试占位值；这证明绑定机制有效，不证明真实模型执行过。

兼容性变化：strict 已升级到 bundle/policy 0.5.0，旧 0.4.0 proof 不能由新客户端升级成 verified。必须重新构建 SP1 guest/host，并升级 Gateway、proxy 和离线 verifier。audit_v4.py 只保留旧算法，不让旧版本跟随新版本号悄悄改变。

5. 实验原始结果及限制

主机是 Ubuntu 24.04.3 / kernel 7.0.0-31-generic。BTF（内核类型信息，供 CO-RE 找到结构字段）可读；tracefs 不可读，但本次 raw tracepoint 的真实 load/attach 成功。只使用 CAP_BPF、CAP_PERFMON；worker 四组 capabilities（特殊内核权限）均为零，没有 CAP_SYS_ADMIN。

源码实验路径和 root-owned 安装物记录在 JSON。实验持有共享非阻塞 flock（操作系统文件锁，防止抢占共享实验主机），结束后两个本次 systemd 服务都为 inactive，锁已释放。未修改 Pearl、GPU 功率、swap 或内核。

```text
+-----------------------+----------------------+---------------------------+
| 场景                  | 结果                 | 实际观察                  |
+-----------------------+----------------------+---------------------------+
| safe/fork/thread      | PASS                 | 正常输出、子进程、线程    |
| partialipc            | PASS                 | 返回部分发送字节数        |
| disk                  | POLICY_REJECTED      | 普通文件成功写入 15 字节  |
| writev/pwrite         | POLICY_REJECTED      | 各成功写入 6 字节         |
| rename/unlink         | POLICY_REJECTED      | 写入和重命名/删除事件     |
| failedwrite           | POLICY_REJECTED      | 尝试被计数，成功字节为 0  |
| egress/logging        | POLICY_REJECTED      | 外部地址尝试 / stderr     |
| overflow/slow         | OBSERVATION_UNKNOWN  | 队列丢失 / 心跳超时       |
| idle write            | 下一请求被拒绝       | 基线污染，健康变为 false  |
+-----------------------+----------------------+---------------------------+
```

disk 场景的目标是 /run 下的普通文件，属于内存文件系统实验；不能把它称为已验证真实普通磁盘成功留存。策略将普通文件写入保守计入 persistent_disk_writes，并不声称已区分所有文件系统的持久性。

外部地址尝试故意失败，不是成功出站传输实验。overflow 是 4096 事件用户态容量测试，产生 7914 丢失/缺口；没有声称强制撑满 BPF ring buffer。日志场景只使用固定 stderr 标记，不是任意敏感日志内容识别。

检测到违规后拒绝响应，不代表已经发生的写入会被撤销。collector 是观察器（observer），不是所有行为的预防执行器；文件系统和网络防护仍依赖受控部署边界。

最初字节断言误把 observer-matrix 的长度写成 14；真实返回是 15。断言改为取固定测试字符串长度，最终 14 场景重新执行通过。没有放宽实际字节数检查。

6. 性能结果：不能隐藏失败

同一主机、相同 worker 程序、相同 GET /safe，两个 Unix socket；collector-off 与 collector-on 都不生成 proof。预热 30 次，有效 200 次，单 worker、串行、非 streaming。collector-on 的 200 个完整 envelope 均无丢失或溢出。该对照包含 RPC、归属检查及请求边界成本，不能直接等同于 BPF 指令本身的开销。

```text
+-----------+--------------+--------------+--------------+
| benchmark | before (ms)  | after (ms)   | delta        |
+-----------+--------------+--------------+--------------+
| p50       | 1.730760     | 32.825849    | +1796.61%    |
| p95       | 1.843988     | 33.530606    | +1718.37%    |
| p99       | 1.904324     | 33.885182    | +1679.38%    |
+-----------+--------------+--------------+--------------+
```

CPU 0.54 秒 / 有效请求墙钟约 6.5588 秒，得到单个逻辑 CPU 的 8.2332%。不会用 32 核主机总核数再除一次来把失败改成通过。

原始 JSON 有初始化标签 collector_overhead=not_measured 没被更新的报告问题；实际数值、200 条完整观察和 FAIL 均保留原样。之后生产脚本修正为 measured，并增加内存峰值（VmHWM，进程至今最大驻留内存）指标、相同 POST 请求集以及不同 JSON 类型/重复键的拒绝测试。新增能力不被倒填到旧报告，旧实验没有峰值内存数值。

7. How：客户离线交付工具

Ed25519 签名验证发布者身份；客户先固定公钥指纹，不能直接相信包里附带的任意公钥。签名发布清单固定至少九项：collector、BPF object、SP1 guest、SP1 host、offline verifier、两份 Cargo.lock、systemd unit、coverage declaration。Cargo.lock 是固定依赖精确版本的清单，防止同一源码构建时悄悄换依赖。

scripts/build_offline_verifier.py 把全部所需项目验证代码装进一个可复现的 .pyz（Python 可执行代码归档），而不只给入口脚本计算摘要。测试确认两次生成的指纹相同，并可在项目目录之外用 Python -I 运行。-I 是隔离模式，减少当前目录及环境导入路径干扰。

这个归档不是包含 Python 解释器和原生密码库的独立二进制。客户运行环境还必须提供受控 Python 3.11+ 和固定 cryptography 48.0.0；发布清单的 build_toolchain 应记录这两者，客户应提供离线安装包。仅校验 .pyz 不证明解释器、密码库或主机未被修改。

构建命令：

```text
python scripts/build_offline_verifier.py --output /release/offline-verifier.pyz
```

build_offline_verifier.py 是打包入口；--output 指定交付归档位置。输出是该完整归档的 SHA-256 指纹，可放进签名清单的 offline-verifier 角色。

验证命令的参数关系：

```text
python -I /release/offline-verifier.pyz
    --manifest <release-manifest.json>
    --signature <release-manifest.sig>
    --public-key-file <客户固定的公钥文件>
    --expected-public-key-fingerprint <客户预置指纹>
    --file <NAME=PATH>  (每个发布物一次，至少九项)
    --evidence <元数据证据包>
    --request <客户自己持有的请求 JSON>
    --response <客户自己持有的响应 JSON>
    --expected-nonce <客户从原始请求保存的一次性挑战>
    --model-digest <客户固定的模型清单指纹>
    --runtime-digest <客户固定的运行清单指纹>
```

这是一个命令的参数布局，不是多条 shell 命令。manifest/signature 确认签名内容；public-key 与 expected fingerprint 确认发布者身份；file 重算每个 artifact（发布文件）指纹；request/response 由客户自己提供，用于重算交换指纹，不复制到证据包；expected-nonce 是客户发请求时保留的一次性随机挑战（nonce，区分相同正文的不同交易），不能使用证据包自报的值来证明这是客户当前请求；SP1 host 必须是已通过签名清单检查的文件。

build_evidence_pack 导出已绑定覆盖对象的 v0.5 SP1 ready 元数据，不赋予 verified 状态；导出不等于验证。verify_evidence_pack 才会执行完整覆盖、签名和真实 proof 检查。未知字段、正文容器、diagnostic/post-audit 冒充 strict、错误 guest、丢失或响应替换均被拒绝。证据对象可从现有内存 proof store 取出；不在 collector 里写普通磁盘。

单元测试中的 Ed25519 私钥临时在内存生成，不是正式发布密钥。离线 CLI 返回的是 offline-verifier-execution，并明确 independent_environment=false，不自动冒充客户独立验收。

8. 还缺什么，什么不能声称

剩余前提没有用测试替身填充：Machine2 未发现 torch/SGLang/transformers 模型环境；真实受控模型命令、客户请求集、正式发布私钥/预置指纹和客户独立验收环境未提供。当前也没有完整真实 HTTP/SP1 故障矩阵、强制 BPF ring saturation、完整客户发布物复现或真实模型性能通过证据。

恶意 root、GPU VRAM 残留、swap、crash dump、备份、外部日志和侧信道不在本次证明内。元数据级观察不证明所有内存已清空，不独立证明供应商没有伪造观察输入，也不保证任意未列出的系统调用不存在留存路径。

现有 ACCEPTANCE: PASS 仅表示 PoC 层验收，原生 component PASS 和本次真实 SP1 PASS 都不能替代 PRODUCTION_ACCEPTANCE: PASS。生产 gate 要求完整 HTTP/SP1、真实模型性能和独立签名离线负面矩阵使用同一实验身份全部通过。

9. Next steps

1) 在受控主机提供由 collector 启动的真实模型命令，保持 Unix socket、零 worker capabilities 和禁用缓存/正文日志。完成定义是同一个真实响应通过完整观察、SP1 和 strict proxy，而不是另一个外部服务返回答案。

2) 用客户请求集重跑 30 次预热和至少 200 次相同序列的双组性能测试，另外测含 SP1 的端到端成本。这样客户知道真实模型的代价，不被轻量样本或证明时间误导。完成定义是 p99 增量不超过 10%、collector 单核平均 CPU 不超过 5%、零丢失且队列有界；不过门槛就保持 diagnostic。

3) 在发布环境用正式密钥签名完整发布物，客户在独立环境重算 artifact、请求/响应/覆盖摘要并验证真实 proof 和所有篡改场景。完成定义是客户无需供应商在线 API 得出验证结论；只有与前两项同一版本全部通过，才允许生产 PASS。

# 受控生产观察器实现说明

2026-10-07 更新：真实 Machine2 原生加载、八场景组件、20 次重复边界和请求外写入守卫已通过，最新证据见 011-Machine2-Request-Boundary-Acceptance.md。固定等待已替换为 BPF 回调在途屏障（确认已准入事件生产结束）和消费确认；worker 归属及请求外基线持续保留，后台风险使后续严格请求失败。这不是完整实现或生产验收完成标记；系统调用家族、成功返回语义、跨边界未结束系统调用、真实模型 HTTP/SP1、性能及客户独立验证仍待完成。严格 Gateway 通过 ZRO_WORKER_SOCKET 接入 collector 所属 worker；外部独立 SGLang 地址不能进入该严格路径。


日期：2026-10-06

本文记录已落地的“单租户、受控 Linux 主机、元数据级观察、同步 fail-closed”实现边界。它是实现说明，不把当前 WSL2 的能力探测写成真实内核验收。

## 1. What：交付了什么

生产候选路径由四个独立角色组成：

- Gateway / Proxy：网关和代理，只负责请求编排与验证，不获得 eBPF 内核权限。
- Collector：独立采集器（collector），负责请求边界、PID 归属和内核事件来源。
- Proof：证明服务（proof service），证明已提交的审计摘要符合策略。
- Offline verifier：离线验证器（offline verifier），客户可以脱离供应商在线后台检查证据。

```text
Client
  |
  v
+----------------------+       Unix socket       +----------------------+
| Gateway / Proxy      | <---------------------> | Collector             |
| no kernel capability |                         | eBPF CO-RE boundary  |
+----------+-----------+                         +----------+-----------+
           |                                                |
           v                                                v
+----------------------+                         +----------------------+
| Single inference     |                         | Linux kernel events  |
| worker, no streaming |                         | metadata only        |
+----------------------+                         +----------------------+
           |
           v
     SP1 proof + client-side verification
```

“证明符合策略”不等于“证明采集器观察到了全部现实”。这是零留存（zero-retention）系统最重要的逻辑边界：证明系统像审计报告的数学校对员，不能自动变成现场摄像头。

## 2. Why：为什么这样拆

推理服务不应自己证明“我没有写盘”。如果推理服务同时是被审计对象和审计报告作者，客户只能相信进程自述。

因此当前 strict 路径要求：

1. 请求开始前建立独立观察会话。
2. 请求期间只允许一个推理请求。
3. 请求结束后绑定 response digest（响应摘要）。
4. 观察封装必须是 `observer-envelope-v2`。
5. 事件源必须声明 `ebpf-co-re`。
6. 事件没有丢失、重放、间隙、溢出或心跳超时。
7. collector binary digest（采集器二进制摘要）必须等于客户信任清单中的摘要。
8. Unix socket 的 `SO_PEERCRED` 必须证明 `root_pid` 就是实际 RPC 对端进程；请求体不能自行声明另一个 PID。
9. SP1 证明和客户端验证完成后才释放响应。

任何一步失败都是 `OBSERVATION_UNKNOWN` 或对应的基础设施错误，不会补零，也不会降级到 strace（系统调用诊断工具）。

## 3. How：当前代码路径

### 3.1 Gateway 选择 collector

`inference_service/app.py` 现在按以下顺序选择观察器：

```text
显式 audit_provider
        |
        +-- 有 -> 使用测试或受控注入的 provider
        |
        +-- 无且设置 ZRO_COLLECTOR_SOCKET
                    |
                    v
             UnixCollectorProvider
```

生产配置至少需要：

```text
ZRO_MODE=strict
ZRO_INFERENCE_BACKEND=sglang
ZRO_PROOF_BACKEND=sp1
ZRO_COLLECTOR_SOCKET=/run/zro-attest/collector.sock
ZRO_TRUSTED_COLLECTOR_DIGEST=sha256:<64 hex characters>
ZRO_MODEL_MANIFEST_PATH=...
ZRO_RUNTIME_MANIFEST_PATH=...
```

`ZRO_COLLECTOR_TIMEOUT_SECONDS` 默认为 5 秒。Unix socket 不可用时，provider 抛出观察错误，服务返回 503，而不是把观察结果视为空事件。

### 3.2 Unix RPC

RPC（Remote Procedure Call，远程过程调用）使用 4 字节大端长度前缀加 UTF-8 JSON。每个请求的 `begin -> heartbeat -> end` 共用一个 Unix socket 连接；连接断开时 collector 会清除活动请求。

```text
begin(request_id, request_digest, root_pid)
       |
       v
heartbeat(monotonic_time)
       |
       v
inference completion
       |
       v
end(response_digest)
       |
       v
CoverageEnvelope v2
```

单帧上限是 64 KiB。无效 JSON、非对象帧、空帧、超限帧、连接中断和 collector 拒绝都会进入 fail-closed 路径。

### 3.3 CoverageEnvelope v2

`CoverageEnvelope`（覆盖封装）是把请求边界、事件范围和完整性失败原因放在同一条不可变记录里的协议对象。v2 新增并严格检查：

- collector version、kernel release、BTF fingerprint。
- request digest、response digest。
- event counts、overflow count、heartbeat count。
- collector binary digest。
- eBPF CO-RE 事件源标识。

严格验证明确拒绝 v1。v1 仍可以留在诊断兼容代码中，但不能授权 strict 响应。

### 3.4 post-audit

`post-audit` 是先返回业务响应、再做诊断观察的模式。它的用途是上线前测量观察器开销和故障率，不是零留存保证。

```text
post-audit response -> X-Zro-Verification: diagnostic
                    -> never verified

strict response     -> complete v2 envelope
                    -> SP1 proof
                    -> client verification
                    -> X-Zro-Verification: verified
```

代理对 `post-audit` 只执行 mock diagnostic 检查；它不会把诊断 bundle 提升成 strict proof。

## 4. eBPF CO-RE boundary

eBPF CO-RE（Compile Once - Run Everywhere，一次编译、按目标内核 BTF 重定位）源码位于 `observer_collector/bpf/zro_observer.bpf.c`。当前源码覆盖元数据事件入口：

- process fork / exec / exit。
- open write intent。
- write / pwrite byte count。
- rename / unlink syscall 入口。
- connect / bind / listen / accept syscall 入口。

源码不读取请求正文、响应正文或任意 syscall payload。当前事件结构记录时间、PID、父 PID、事件类型和数值元数据；它不宣称已经覆盖 GPU VRAM、swap、crash dump、备份或恶意 root。

用户态加载和事件消费现在由 Rust `libbpf-rs` loader 实现：启动时加载对象、attach（挂载）所有程序、消费 ring buffer（内核到用户态的有界事件队列），并读取内核侧丢失计数。请求边界由 collector 建立，Python 服务只通过 Unix socket RPC 调用它。`observer_collector/build.sh` 是受控构建入口：缺少工具或不可读 BTF 时以 `BLOCKED` 退出。

真实 loader 的 fail-closed（失败即拒绝）路径包括：BPF object 缺失、BTF 缺失、任一程序 attach 失败、ring buffer 建立失败、事件 ABI 解码失败、未归属 PID、心跳超时、ring buffer 丢失、统计计数读取失败和请求连接中断。任何一种情况都不会生成可授权 strict 响应的 envelope。

当前 WSL2 事实：

- Ubuntu 24.04.4 LTS。
- kernel `6.6.87.2-microsoft-standard-WSL2`。
- BTF 文件存在。
- tracefs 不可读。
- `bpftool`、`libbpf-dev`、`libelf-dev` 和 `pkg-config` 已安装。
- CO-RE 对象、Rust 默认 build 和 `--features ebpf` build 均已通过。
- 真实 loader attach 返回 `EPERM`，原因是当前 WSL2 内核权限/资源限制；因此没有真实 ring-buffer 事件验收。

所以 WSL2 只能作为开发验证环境，不能作为真实 eBPF 生产验收环境。

## 5. 客户离线信任

发布清单由 `scripts/gen_release_manifest.py` 生成，签名使用 Ed25519。清单包含：

- source revision。
- collector、SP1 guest、offline verifier 和 lockfile 的摘要。
- coverage scope。
- reproducible build instructions。
- known limitations。

客户可以执行：

```text
python scripts/gen_release_manifest.py \
  --source-revision <git-revision> \
  --file collector=/path/to/zro-observer-collector \
  --file verifier=/path/to/offline-verifier \
  --file proof-host=/path/to/proof-host \
  --output release-manifest.json \
  --private-key-file <private-key-file> \
  --signature-output release-manifest.sig

python scripts/verify_release_manifest.py \
  --manifest release-manifest.json \
  --signature release-manifest.sig \
  --public-key-file <pinned-public-key-file> \
  --file collector=/path/to/zro-observer-collector
```

客户信任链是：

```text
固定公钥指纹
       |
       v
验签 release manifest
       |
       v
比对二进制 / lockfile digest
       |
       v
离线重算 request / response / audit digest
       |
       v
验证 CoverageEnvelope v2 + SP1 bundle
```

这条链不要求客户相信供应商在线 API；在线组件只负责传输，最终判断可以在客户环境完成。

## 6. 已验证与未完成

已验证：

- Python 全量测试保持通过。
- strict 只接受 v2 envelope 和受信任 collector digest。
- collector socket RPC 帧有界，连接生命周期有测试。
- post-audit 不能输出 `verified`。
- Ed25519 发布清单可签名、验签和检测篡改。
- eBPF C 源码和 Linux 构建脚本已纳入版本控制。
- systemd 单元不授予 `CAP_SYS_ADMIN`，只声明 `CAP_BPF` 和 `CAP_PERFMON`。
- Rust `libbpf-rs` loader 已实现对象加载、全程序 attach、ring-buffer 消费、PID tree 归属、BPF 丢失计数和 v2 envelope 输出。
- 长请求由 Python provider 周期性发送 heartbeat；不会因为一次性 heartbeat 后推理超过 5 秒而误判超时。
- systemd 设置 `LimitMEMLOCK=64M`，但仍不授予 `CAP_SYS_RESOURCE`；生产主机需在专用环境验证该限制足够。

未完成：

- 当前 WSL2 能编译带 libbpf 的 Rust feature，但不能加载 eBPF 程序，也没有真实 ring buffer 事件验收。
- Rust collector 在 WSL2 attach 失败时明确返回 `OBSERVER_UNAVAILABLE`；它不是“可用但没有证据”的假 collector。
- 真实 Linux integration matrix（集成矩阵）仍需在 Ubuntu 24.04、kernel 6.6+、BTF 和最小 capabilities 的专用主机执行。
- 客户生产验收仍需 Ubuntu 24.04、kernel 6.6+、BTF、libelf、clang、bpftool 和最小 capabilities 的专用主机。

## 7. 证据边界

即使所有当前测试通过，也只能说明协议和失败语义工作正确。它不能单独证明：

- 宿主机管理员没有篡改 collector 或内核。
- GPU VRAM 中没有残留。
- swap、crash dump、备份和日志系统没有保存内容。
- side channel（侧信道）不存在。
- 观察器没有被恶意硬件或内核替换。

这些边界必须出现在客户合同、部署手册和 release manifest 的 known limitations 中，而不是藏在实现细节里。

2026-10-07 v0.5 更新：012-Syscall-Returns-and-Customer-Verification.md 和两份 012 JSON 记录初次 v0.5 组件证据。真实 syscall entry/return、描述符分类、14 场景/20 边界和 SP1 覆盖包承诺绑定已通过组件检查。200 次轻量 Unix 样本性能未通过；真实模型、完整 HTTP/SP1 故障、ring saturation、正式客户密钥和客户独立验证仍缺少验收。旧 0.4 strict proof 不再被 0.5 客户端接受。生产状态保持 BLOCKED，不把组件 PASS 当作生产 PASS。

最终更新见 013-Heartbeat-and-Offline-Request-Identity.md：15 个原生组件场景、迟到心跳超时保留、同连接心跳排空、客户 expected-nonce 和最新真实 SP1 绑定通过；轻量样本性能仍 FAIL（p99 +1681.60%，单核 CPU 7.96%），生产保持 BLOCKED。

2026-10-07 真实模型前提检查：014-Controlled-Model-Runtime-Readiness.md 与 014 JSON 记录启动阻塞。SGLang 默认 HTTP/TCP 初始化与当前 AF_UNIX-only 配置冲突；原生受限进程执行固定版本的默认端口辅助函数得到 EAFNOSUPPORT。未执行模型推理，未放宽权限。独立回环网络只作为待授权建议；013 仍是最新内核观察与 SP1 组件证据，生产保持 BLOCKED。

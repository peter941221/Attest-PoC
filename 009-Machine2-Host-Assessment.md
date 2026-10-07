Machine2 主机实测评估

1. 结论与范围

2026-10-07 已通过 SSH（Secure Shell，用于远程执行命令的加密连接）实测 Pearl-OptionB 使用的 Machine2。该机器满足批准方案中的 Ubuntu 24.04、Linux kernel 6.6+、可读 BTF 等基础条件，可以作为下一轮真实观察器验收的实验主机。它是共享实验机器，不应被描述为已经通过验收的独占生产部署。

```text
HOST_FOUND_NEEDS_PROVISIONING
REAL_BPF_ATTACH: NOT_RUN
PRODUCTION_ACCEPTANCE: NOT_RUN
```

此前的缺口不再是“没有找到真实 Linux 主机”，而是尚未在这台主机准备依赖、配置独立观察器服务，并执行真实加载、故障和性能验收。

主要环境采样时间为 2026-10-07 04:21:18 UTC，即北京时间 2026-10-07 12:21:18。GPU 和实验锁状态仅代表采样瞬间，不预留后续实验时段。

2. 实测证据

连接配置由邻居项目现有的 scripts/machine2_round_launch.py:39 读取。本次使用本地 known_hosts 中已有的主机公钥和 RejectPolicy，拒绝未知或不匹配的主机身份，没有使用该辅助脚本默认的自动信任策略。凭据未输出，也未复制到 Attest-PoC。

远程只读环境查询的原始输出节选：

```text
"hostname": "germany"
"kernel_release": "7.0.0-31-generic"
"PRETTY_NAME": "Ubuntu 24.04.3 LTS"
"architecture": "x86_64"
"cpu_count": 32
"MemTotal": "131572088 kB"
"SwapTotal": "8388604 kB"
"shared_experiment_lock": "free_at_probe"
```

Linux kernel（内核，操作系统管理进程和设备的核心部分）的版本实际为 7.0.0-31-generic，超过本项目 6.6 的最低门槛。systemd-detect-virt 返回 none，当前主机不是之前用于开发的 WSL2 环境；该查询本身不构成硬件可信证明。

BTF（BPF Type Format，描述内核数据布局的类型文件）是本观察器构建和加载的输入，不是运行成功的证明。本次 /sys/kernel/btf/vmlinux 可读，大小 7116000 bytes，SHA-256 为 c0c2d95eb84d04b2332c7a456b9d6cf4d18974ee439abd1b44c20d9f738bcd38。

GPU 查询原始输出：

```text
NVIDIA GeForce RTX 5090, 595.71.05, 32607, 114, 0
```

字段依次为 GPU 名称、驱动版本、总显存 MiB、已用显存 MiB、GPU 使用率百分比。本次 nvidia-smi 的 compute-apps 查询为空，但主机上仍有 Python 进程；不能据此宣称整台机器完全空闲。

3. 工具和授权缺口

bpftool version 查询成功，输出 bpftool v7.7.0，using libbpf v1.7。它是真正可执行的工具，不只是存在一个同名路径。

Rust 工具链已安装，rustup toolchain list 输出 stable-x86_64-unknown-linux-gnu (active, default)。cargo 和 rustc 位于 /home/peter/.cargo/bin；非登录 SSH 会话的 PATH 未包含该目录，因此最初的路径查询漏检，不应误报为未安装。具体编译器版本仍需在正式构建记录中固定。

Clang（将 C 观察程序编译为 BPF 发布物的编译器）、libbpf-dev 和 libelf-dev（构建加载器需要的开发包）目前未安装。pkg-config 的 libbpf/libelf 查询均失败，dpkg-query 也未找到对应开发包。

普通 SSH 用户为 UID 1001，初始有效能力列表为空，CAP_BPF 和 CAP_PERFMON 均为 false。Capabilities（Linux 将管理员能力拆分后的权限）需要按批准方案仅授予独立 collector 服务，不能授予推理 worker。普通用户无法读取所查询的 tracepoint 文件，不能据此推断管理员配置后的真实加载一定失败。

初始 sudo -n true 要求密码；随后使用现有凭据执行 sudo id -u，结果为 0。sudo（按授权以管理员身份执行命令）已确认可用，但本次只查询身份，没有安装软件、创建用户、配置服务或加载 eBPF 程序。

Swap（将内存页换出到磁盘的机制）仍启用。本次只记录这一限制，没有关闭共享主机的 swap。该状态不能被包装为正文永不落盘的证明。

4. 本次操作边界

原有 Machine-2 VPN 隧道起初为 Disconnected，已按邻居项目记录重连并确认 Connected。VPN（Virtual Private Network，通往内网机器的网络隧道）恢复仅用于访问已有主机；未修改隧道配置或保存新凭据。

未启动挖矿、模型推理或 GPU benchmark；未停止其他任务；未修改 GPU 功率、主机权限、swap 或远程文件；未修改 Pearl-OptionB 的源码。检查共享实验锁时仅短暂探测既有锁文件，没有启动实验或持有实验租约。

5. 后续验收条件

准备工作需要补齐构建依赖，并在独立路径配置批准方案中的 collector。该阶段完成只代表能构建和启动服务，不能输出生产通过标记。

正式运行前必须重新检查 GPU 占用并遵守 Machine2 共享实验锁；随后执行真实 BPF load/attach 和事件矩阵。load/attach 指将观察程序交给内核并挂到指定事件入口，成功收事件才说明观察器真的工作，单纯编译不算。

功能、故障、性能以及客户离线验证全部通过后，才可依据 008-Production-Acceptance.md 的门槛报告 PRODUCTION_ACCEPTANCE: PASS。此次只读预检没有执行这些步骤，不得替代最终验收。


2026-10-07 后续状态：本文保留安装前的只读快照。随后已安装批准的构建依赖并完成真实原生加载、八场景组件测试和双目录构建对照。最新证据及未完成的生产门槛以 010-Machine2-Native-Observer-Acceptance.md 和对应 JSON 为准；不要把本文的旧依赖缺失快照解释成当前状态。

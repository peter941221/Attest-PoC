018 - 受限 Netlink 接口查询与内核门禁验收

记录日期：2026-10-08。

结论：源码、协议校验、Windows/WSL 回归和 Machine2 原生构建通过；真实主机已确认门禁不可用时不启动 worker。但 Machine2 的当前启动配置没有启用 bpf LSM，因此尚未完成实际查询放行/拒绝、完整模型请求和生产验收。没有修改内核启动配置、重启共享主机、增加 capability 或干扰其他 GPU 任务。

1. What：实现了什么

Netlink 是 Linux 程序向操作系统内核发送控制消息的通道。NETLINK_ROUTE 是其中管理网络接口、地址和路由的一种协议。模型框架的 getifaddrs 需要查询接口和地址，但允许这个协议本身不等于只允许查询。

本轮新增内核门禁（BPF Linux Security Module, BPF LSM）：在操作系统真正执行操作前检查并拒绝不符合规则的动作。观察器继续负责记录元数据；门禁负责阻止越界，两者不是同一件事。

```text
[私有网络空间：只有 lo，无外部路由]
                    |
                    v
[门禁加载与六个安全钩子挂载成功]
                    |
                    v
[collector 启动零额外权限的 worker]
                    |
                    v
[仅 NETLINK_ROUTE + 内核目标 + 两种接口查询]
                    |
                    v
[元数据事件 + 门禁计数 + 覆盖摘要 + SP1 审计证明]

门禁不可用 --> worker 不启动 --> 不产生可放行的请求证据
```

worker 是实际处理模型请求的受管子进程，不是 Gateway，也不是主机上另一个独立启动的模型服务。

允许的 socket 创建是 Ubuntu glibc 2.39 实际使用的 SOCK_RAW | SOCK_CLOEXEC + NETLINK_ROUTE；允许的消息是其固定 20 字节控制格式：RTM_GETLINK=18 查询接口，RTM_GETADDR=22 查询地址，flags=0x301，sender=0，family=AF_UNSPEC，填充字节为零。一次只能有一个完整消息。

不允许其他 Netlink 协议、用户进程目标、多播订阅、额外读操作、修改接口/路由、批量消息、附加字节或不支持的标志。不同 libc 如果使用不同格式，也不会自动扩大范围；需要另行验证。

第六个 socket_setsockopt 钩子拒绝受控 Netlink socket 的所有选项变更，包括 NETLINK_ADD_MEMBERSHIP。多播（multicast）是把一条通知送给多个订阅者；只检查 bind 的订阅字段并不能封住这个额外入口。原五钩子工程快照保存在 018-Machine2-Netlink-Guard-Five-Hook.json，不是当前可接受的门禁证据。

2. Why：为什么必须检查内核复制后的消息

检查用户程序内存后再让内核读取同一块内存，会存在检查和使用之间的竞争（time-of-check to time-of-use, TOCTOU）：另一条线程可能在检查之后改写内容，像验过通行证之后又换了一张证件。

本实现使用 netlink_send 安全钩子检查已经复制到内核缓冲区的消息，不在原始用户缓冲区上做授权判断。socket_sendmsg 的目标检查读取内核保存的地址；bind/connect 也检查内核地址。这里只检查固定协议控制元数据，不采集或保存推理问答正文。

原始机制来源：
https://raw.githubusercontent.com/torvalds/linux/v6.6/net/netlink/af_netlink.c
https://raw.githubusercontent.com/bminor/glibc/glibc-2.39/sysdeps/unix/sysv/linux/ifaddrs.c
https://docs.kernel.org/bpf/prog_lsm.html

Linux 6.6 源码显示先 memcpy_from_msg，再 security_netlink_send。该源码用于解释机制；Machine2 实际运行 7.0.0-31-generic，源码阅读不是实际挂载成功的证据。主机当前头文件也确认存在 netlink_send 等安全钩子，见 018-Machine2-Kernel-Guard-Readiness.json。

实现位置：
- observer_collector/bpf/netlink_query.h：内核与 C 单元测试共享的消息规则。
- observer_collector/bpf/zro_netlink_guard.bpf.c：协议、目标和复制后消息检查。
- observer_collector/src/netlink_guard.rs：加载前检查、六个程序挂载、固定命名空间和读取计数。
- observer_collector/src/main.rs：先建立门禁再启动 worker，新增描述符类 7，门禁不可用时拒绝。

网络空间身份（network namespace identity）区分只含 lo 的受控网络与宿主网络。规则只针对该受控空间，不把宿主其他服务改成同一策略；受控任务使用跨空间 Netlink socket 也会被拒绝。

3. How：部署与客户验证绑定

规范 systemd unit 现在配置 AF_NETLINK，同时强制配置 ZRO_NETLINK_GUARD_OBJECT。这不是单独增加 socket 白名单：门禁先加载，加载或挂载失败就不会启动 worker。不得删除门禁变量而保留扩大的通信配置来绕过拒绝。

权限保持 CAP_BPF、CAP_PERFMON；没有 CAP_SYS_ADMIN、CAP_NET_ADMIN。PrivateNetwork、NoNewPrivileges、ProtectHome、MemoryDenyWriteExecute 等原限制不变。实际挂载是否能在这组权限下通过，还必须在启用 bpf LSM 的目标主机实测；不能根据编译通过增加权限或声称已通过。

新的 linux-syscall-v4 保持 144 字节物理事件布局，但扩展了 Netlink 元数据语义，必须带 netlink_guard 证据。证据包含固定规则、命名空间、对象摘要、六个钩子和允许/拒绝计数。没有门禁的 Netlink 事件会使观察状态失败；门禁拒绝计数不会在请求开始时清零。

历史 linux-syscall-v3 保留无 Netlink 扩展的编码兼容，不是 v4 的降级替代品。客户固定门禁摘要后，v3 证据会被拒绝，不能把缺失门禁的交换标成新版 verified。

Gateway 与客户 proxy 使用 ZRO_TRUSTED_NETLINK_GUARD_DIGEST 固定门禁文件摘要。离线验证器从已验签清单中的 netlink-guard-object 发布物重算摘要；v4 包缺少该发布物时，在执行 SP1 验证前就拒绝。SHA-256 摘要是文件指纹，不是加密，也不是对代码无漏洞的保证。

门禁证据也进入完整覆盖摘要（coverage commitment），即把观察说明整体做成固定指纹，再绑定到已有 SP1 审计证明。修改门禁字段会改变该摘要。SP1 guest/host 本轮没有修改，也没有生成真实 v4 模型证明；签名/格式单元测试中的证明验证器是明确的测试替代物。

当前最终三个 Machine2 组件文件的 SHA-256：
```text
collector : 2a0c968ab11c9cc45af1c4ae208f933ea6b0a2bdaefcb7ae79e72363ad060447
observer  : 01c2542da2a949157e8c70dd6a3439b225c89948eb761e01547d27a81058f343
guard     : d982735709e00142d76ed22cf4f381657b2cab2dfe2dd584ce1762ec824e031f
```

这些是工程快照的文件身份，不是正式签名客户版本，也没有完成独立可复现构建验收。

4. 实测结果与证据层级

```text
+------------------------------+-------------------------------+
| 检查                         | 结果                          |
+------------------------------+-------------------------------+
| Windows Python               | 199 项，190 通过，9 Linux 跳过 |
| WSL Python                   | 199 项全部通过                |
| WSL / Machine2 Rust          | 23 项全部通过                 |
| WSL / Machine2 两个 BPF 构建 | 通过                          |
| Machine2 共享 C 消息规则测试  | 10 项全部通过                 |
| Machine2 门禁缺失启动测试    | worker 未启动，available=false |
| 真实 BPF LSM 查询放行/拒绝   | BLOCKED，尚未执行             |
| 完整真实模型 / v4 SP1        | 尚未执行                      |
| 生产性能 / 正式客户独立验收  | 未完成                        |
+------------------------------+-------------------------------+
```

Machine2 的十项 Python 测试包括共享 C 校验器和证据规则；它们不是十个实际内核拦截场景。原生编译仍有生成的 vmlinux.h 中五条声明警告，报告原样保留，没有关闭检查或伪装成无警告构建。

证据文件：
- 018-Local-Verification.json：最终回归、源码摘要与原生运行源码匹配检查。
- 018-Machine2-Netlink-Guard.json：原生构建、受限 systemd 属性、未启动 worker 和清理结果。
- 018-Machine2-Netlink-Guard-Initial.json：首次没有选择主机既有 clang-18，构建被拒绝的原始结果。之后使用已记录的 CLANG=clang-18、CARGO_BUILD_JOBS=2 重试，没有安装新编译器。
- 018-Machine2-Kernel-Guard-Readiness.json：实际安全模块、头文件钩子及原始机制核对。

5. 当前阻塞为何不能静默绕过

主机编译配置有 CONFIG_BPF_LSM=y，但实际启用的安全模块列表没有 bpf。编译支持只是“设备已装进系统”，实际启用才是“门禁接通”。配置文件中的 y 不能代替运行状态。

受限原生服务的真实结果：
```text
reason             = BLOCKED_NETLINK_GUARD: bpf LSM is not active
loader_ready       = false
worker_ready       = false
production_usable  = false
worker_not_spawned = true
```

现场回读确认 capability 仍只有 cap_perfmon/cap_bpf，PrivateNetwork、ProtectHome、NoNewPrivileges 和 MemoryDenyWriteExecute 都启用。只停止本轮临时服务，回读为 inactive，实验锁已释放。主机有其他 GPU 任务，本轮没有启动 GPU 实验或停止它。

本轮没有修改 LSM 启动名单、重启主机、放宽可执行内存权限、改变 swap、清除后台错误或释放业务响应。增加运行中的安全模块或重启共享主机不包含在“受限接口查询”的批准范围内。

原有启动缓存/后台活动归属、真实故障矩阵、ring buffer 饱和、性能、签名发布和客户独立验收仍需完成。013 的性能失败证据不因新门禁构建通过而失效。hostile root、GPU 残留、swap/crash dump/备份与侧信道限制仍然存在。

6. Next steps

1. 在已启用 bpf LSM 的专用 Linux 实验环境执行真实加载和六钩子挂载。目的在于确认设备真正接通，而不是只存在源码。完成标准是仍只使用批准权限，正常查询成功，协议/目标/操作越界被实际内核拒绝；未满足就保持 BLOCKED，不自动调整共享主机。

2. 重跑真实模型初始化与完整问答链路，保留原始失败和后台错误。客户由此获得属于实际 worker 的交换证据；完成标准是原始问答摘要、v4 覆盖和真实 SP1 证明绑定，故障不释放业务正文，而不是仅健康检查返回成功。

3. 通过真实性能门槛后，签署包含 guard 对象的正式发布清单，在客户独立环境执行正常与篡改验证。目的在于让客户不依赖供应商或网站的绿色按钮。完成标准是正常包通过、篡改/降级/缺失发布物失败，且所有剩余限制公开。

回退必须整体恢复历史无 Netlink 配置和相匹配的 collector/观察程序/客户端，不能只去掉门禁变量而保留 AF_NETLINK。所有未完成请求应作废；没有在本轮执行回退、提交或推送。

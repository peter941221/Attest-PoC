015 - 受控 SGLang 的独立回环网络

日期：2026-10-07。

结果：网络隔离兼容问题已在真实 Machine2 上解除；真实模型生产验收仍未完成。
本记录不使用 IMPLEMENTATION_COMPLETE 或 PRODUCTION_ACCEPTANCE: PASS。

本系统记录元数据（metadata），即动作的标签，例如哪个进程连了哪个端口、写了多少字节，而不是请求或响应正文。eBPF（extended Berkeley Packet Filter）是 Linux 运行小观察程序的机制；这里用它记录指定进程的这些动作。

1. What：本轮解决了什么

SGLang 0.5.19 的内部进程需要 TCP。TCP（Transmission Control Protocol）是程序通过地址和端口建立可靠连接的方法；本项目只允许它用于同一个隔离环境里的进程通信。

014 中的 AF_UNIX-only 配置禁止创建任何 IPv4/IPv6 socket。Socket 是程序的通信端点；AF_UNIX 是通过本机文件路径通信的类型，AF_INET/AF_INET6 是使用 IPv4/IPv6 地址的类型。原配置连内部通信端点也禁止了，所以原始端口辅助函数得到 EAFNOSUPPORT（错误码 97，地址类型不受支持）。

本轮采用已经批准的独立网络命名空间（network namespace）。它是 Linux 给一组进程单独提供网卡和路由表的功能，类似只有内部分机、没有外线的办公室。

回环（loopback）是发回同一网络空间的通信，IPv4 地址通常为 127.0.0.1，IPv6 为 ::1。两个网络空间里的 127.0.0.1 不是同一个服务地址。

```text
Host network                         Private network namespace
+-------------------+                +-----------------------------+
| Gateway / Proxy   | -- pathname -->| Collector                    |
| no BPF capability |    Unix socket |   +-- supervised Unix front   |
+-------------------+                |          +-- SGLang children  |
                                     |              TCP on lo only |
                                     |                             |
Internet / host LAN <----- X --------| no external interface/route  |
                                     +-----------------------------+
```

以上图中的 pathname Unix socket 是文件系统里的通信入口，不是 TCP 端口。主机上的 Gateway 仍可访问该文件；网络空间隔离不会把这个文件入口变成公开网络服务。

Gateway 是接收并转交业务请求的入口，不直接拥有内核观察权限。IP 地址（Internet Protocol address）是通信收件地址；使用 IP 类型并不等于可以上互联网，还必须有相应网络空间的网卡和路由。

2. Why：不是简单放开网络权限

当前 systemd 配置同时设置 PrivateNetwork=true 和 RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6。systemd 是 Linux 的服务管理程序：它在启动服务前建立隔离环境，不需要把建立隔离环境的权限交给 worker。

collector 仍只有 CAP_BPF/CAP_PERFMON。Capability 是细分的操作权限；这两项用于加载观察程序和读取内核事件，不是完整管理员权限。worker 的继承、许可、有效、环境四组 capabilities 都必须为零。没有增加 CAP_SYS_ADMIN，没有关闭 NoNewPrivileges、ProtectSystem、ProtectHome 或 MemoryDenyWriteExecute。

NoNewPrivileges 禁止执行程序后获得新的权限；ProtectSystem 把系统目录限制为只读；ProtectHome 隐藏用户主目录；MemoryDenyWriteExecute 禁止新建同时可写和可执行的内存。CAP_SYS_ADMIN 是广泛的系统管理权限，本轮没有授予它。

新的边界允许内部 IPv4/IPv6 通信，但不是把所有私有 IP 都当安全。10.x、172.16-31.x、192.168.x 和链路本地地址也可能连接其他机器，现在一律归为非回环目的。只有隔离身份有效时，回环通信才能计为允许通信。

3. How：实现和证据绑定

内核 ABI（Application Binary Interface）是 C 观察程序与 Rust 接收程序约定的二进制事件布局，像双方必须使用同样尺寸的信封。本轮从 128 字节升级为 144 字节，版本为 linux-syscall-v3。

CO-RE（Compile Once - Run Everywhere）在加载时按照目标内核的类型信息定位字段，避免把开发内核的结构位置硬编码到另一台主机。它不能修正错误的读取长度，因此 IPv6 的数组指针问题仍必须在源码中修复。

每个事件增加：

- 发起事件的进程网络空间 inode。
- 网络 socket 所属网络空间 inode。

inode 是内核对象的编号。本项目用它比较进程和通信端点是否属于同一个隔离空间，不把它当永久、不可伪造的硬件身份；空间销毁后，编号可能被复用。

Rust 在启动 worker 前检查真实网络空间、只有 lo 网卡、没有非回环路由；在 RPC（Remote Procedure Call，这里指 Unix socket 上的操作消息）期间检查存活身份、整个 worker 子树的网络空间和权限。内核事件中出现不同的进程/网络 socket 空间编号，会留下 network_namespace_mismatch，并拒绝严格放行。

文件描述符（file descriptor）是程序持有的已打开资源编号，例如 fd 3 可能是一条已经连好的外部连接。创建隔离环境不应保留这种旧连接：collector 在 exec 前使用 close_range + CLOSE_RANGE_CLOEXEC，worker 的三个标准输入输出也替换为 /dev/null；Python 子进程继续使用 close_fds=True。

CoverageEnvelope v2 新增 network_isolation 对象，并严格校验：

```text
version                = private-loopback-v1
namespace_inode        > 0
host_namespace_inode   > 0 and different from namespace_inode
interfaces             = [lo]
non_loopback_routes    = 0
inherited_fds_closed   = true
```

host_namespace_inode 来自管理员在主机网络空间内取得的真实编号，是受保护部署配置，不是 Gateway 自报的字段。客户必须信任该部署边界和 collector；系统仍不抵抗恶意 root 伪造配置或内核。

新字段进入完整 envelope 指纹（commitment）。指纹是根据全部字段计算的固定摘要，改变任一字段就应得到不同结果。SP1 是验证指定程序执行结果的工具：它绑定这个摘要，而不是替客户证明主机管理员绝对诚实。

旧 envelope 缺少新增字段时，原来的序列化不会偷偷添加默认值，历史摘要保持不变；但当前严格验证器拒绝缺少隔离证据或 linux-syscall-v3 的旧格式。历史证据应配合历史版本验证器使用，不能用新版本冒充已升级的观察覆盖。

4. 真正的受控 SGLang 前端

scripts/run_controlled_sglang.py 启动只监听文件路径型 Unix socket 的 Python 前端；inference_service/controlled_worker.py 通过显式参数数组启动真实 SGLang 子进程，不使用 shell 命令字符串，不转发给外部独立模型。

前端与子进程必须使用同一个、安装了 SGLang 0.5.19 的解释器。配置必须是绝对路径的 root-owned、非组/其他用户可写的普通文件。

前端启动后会验证实际回环监听端口的 socket inode 属于自己的 SGLang 子树；同端口存在无关进程不能被当成引擎就绪。进程 start time（启动时间标识）和 pidfd（内核提供的进程句柄）用于避免进程号复用；退出、隔离变化或响应完成后的身份丢失都会阻止返回模型正文。

清理时也通过 pidfd 和启动时间核对目标，不能把已经复用的 PID 当成原进程终止。生命周期记录会清除已退出或复用的编号，最多保留 1024 项；身份收集失败会先尝试终止已确认进程，再显式报告失败，不把清理错误吞成成功。

白名单环境只接受明确的 CUDA 和线程配置。CUDA 是 NVIDIA GPU 的软件工具环境，本项目默认固定 /usr/local/cuda-13.0 和 12.0f；不会继承主机代理、令牌或任意 PATH。模型下载被置为离线，缓存路径指向 /run，默认不向普通磁盘写正文。

GPU（Graphics Processing Unit）是显卡上的并行处理器，本项目用它计算模型；VRAM（Video Random Access Memory）是它的显存。观察 CPU 侧的系统动作并不等于证明显存已经擦除。

这不是对缓存/JIT 的豁免。JIT（Just-In-Time compilation）是程序运行时生成执行代码的机制；若实际模型在已有内存执行限制或基线观察规则下无法运行，必须报告阻塞，不得静默关闭限制或跳过事件。

基线（baseline）是请求之外继续记录的背景动作，用于避免把空窗当作安全；gate 是把事件归入当前请求的开关。内核 ring buffer（环形缓冲区）是保存待接收事件的固定空间，满了会丢事件；它与 Rust 接收后的有界队列不是同一个缓冲区，两个溢出测试不能互相替代。

前端只允许一个非流式请求。流式（streaming）是边生成边返回内容，本轮不支持，因为那样不能等完整观察和证明结束后才释放正文。第二个请求在读取正文前得到 ENGINE_BUSY；正文上限 2 MiB、接收期限 10 秒、引擎期限最多 300 秒。Unix HTTP 服务还限制连接并发和待接收队列。正文、访问日志和子进程输出不写入证据文件。

示例受保护配置位于 observer_collector/systemd/worker.json.example；环境样例为 collector.env.example。它们不是已经部署好的生产发布物：解释器、模型、源码包都应先安装到 /opt 的受保护路径，不能直接借用 ProtectHome 隐藏的邻居开发环境。

管理员取得主机网络空间编号的命令：

```text
stat -Lc %i /proc/1/ns/net
```

stat 读取对象元数据；-L 跟随 /proc 的链接，-c %i 只输出 inode 编号；/proc/1/ns/net 指主机 init 进程的网络空间。必须在目标主机的主机空间内执行，而不是在隔离服务里取自己的编号。将实际数字写入 root-owned collector.env 的 ZRO_HOST_NETNS_INODE；示例中的占位符不能直接使用，错误或缺失值会阻塞启动。

5. 本轮真实结果

```text
+---------------------------------------------+---------------------------+
| Check                                       | Result                    |
+---------------------------------------------+---------------------------+
| Native private namespace / only lo / routes  | PASS                      |
| Internal TCP / host pathname Unix socket    | PASS                      |
| External address connect                    | denied, errno 101         |
| Pinned original SGLang port helper          | PASS, helper only         |
| Worker four capability masks               | all zero                  |
| Writable + executable memory mapping       | denied                    |
| Real BPF load / attach / consumer           | PASS                      |
| Native kernel component cases              | 18 / 18 expected outcomes |
| Repeated safe request boundaries            | 20 / 20 PASS              |
| Idle write invalidates next request         | PASS                      |
| Real SP1 prove / verify / four tamper cases | PASS                      |
| Full SGLang model request / production gate | BLOCKED, not measured     |
+---------------------------------------------+---------------------------+
```

证据文件：

- 015-Machine2-Private-Network.json：原生隔离配置、内部连接、外网拒绝、固定源码端口辅助函数；未导入完整 SGLang，未运行模型。
- 015-Machine2-Network-Observer-Matrix.json：真实 Rust collector/BPF 的元数据 fixture（可控小测试进程，不是模型）、18 场景和 20 次边界。完整 HTTP/SP1 故障矩阵仍未完成；overflow 是用户态有界队列溢出，不是真实 BPF ring 饱和。
- 015-SP1-Network-Binding.json：真实证明生成和验证；修改网络空间编号并重算外层摘要，仍被 SP1 拒绝。模型/runtime 摘要是组件测试占位值，不是客户真实模型验收。
- 015-Machine2-Runtime-Candidates.json：三个现有原生 Python 环境的包元数据。一个有 Torch 2.13.0+cu130 等依赖，但三个都没有 SGLang；没有改动邻居环境。CUDA 13.0 编译器确实存在，不能把缺少应用包误写成缺少 CUDA。
- 015-Local-Verification.json：本轮 Python/Rust 回归测试结果。

最终本地回归：Windows 169 项，163 通过、6 项 Linux-only 跳过；WSL 169 项全部通过；Rust observer 20 项通过。Windows 跳过不算通过，WSL 通过也不替代原生内核验收。

collector 的 production_usable=true 表示该组件当时具备加载、worker、边界和隔离条件，不等于整套产品 PRODUCTION_ACCEPTANCE: PASS。原生 fixture 不使用真实模型，不包含完整 HTTP 故障或客户发布验收。

初次矩阵保留在 015-Machine2-Network-Observer-Matrix-Initial.json。IPv6 发送被误判，因为 BPF_CORE_READ_INTO 的读取长度是 sizeof(*dst)：数组退化为字节指针后只读一个字节。修复为传递 &event->remote_ipv6，读取完整 16 字节，并把读取失败计入 loss；没有把未知目的补成安全地址。

第二次记录保留在 015-Machine2-Network-Observer-Matrix-Boundary-Guard.json。18 场景全部正确，但 idle-write 测试只接受 background_activity 标签；真实写入也可能撞上关闭 gate 的阶段，得到 boundary_activity。判定现在接受这两个明确的请求外写入原因，同时仍要求下一请求 OBSERVATION_UNKNOWN、production_usable=false；空原因、其他故障原因或仍可用状态都不能通过。没有添加 sleep 来改变竞态，也没有修改 collector 的失败语义。

每次原生实验只操作自己的版本目录和 systemd 单元，使用无头 CLI、已有主机密钥和共享非阻塞锁。最终服务已停止，锁已释放；没有改变主机 swap、GPU 功率或邻居 workload。

6. 客户意义和没有证明的事情

客户获得的是一个更准确的边界：模型内部所需的 TCP 可以使用，但主机 LAN 和互联网不是允许出口；网络空间身份进入与当前请求、响应绑定的证明。旧证据缺失这些字段时，客户验证器不会默认补成完整。

```text
Correct internal communication
           +
Verified observer identity and complete event boundary
           +
Request / response / network evidence bound by SP1
           |
           v
Candidate for strict release, only after all remaining gates
```

本轮仍不证明恶意 root 防护、GPU VRAM 擦除、swap/crash dump/备份治理、侧信道防护或硬件可信启动。允许的 Unix 通信也不是对所有主机本地代理服务的安全证明；部署仍需要可信服务、可信 socket 权限和单租户边界。

013 的轻量 fixture 性能 gate 失败，不能被本轮功能通过覆盖。当前版本真实模型的性能增量未测量。正式发布签名、实际模型/runtime manifests、完整故障矩阵、真实 ring 饱和和客户独立离线验收仍未完成。

7. Next steps

1. 在 /opt 建立独立、版本固定的 SGLang 环境和模型目录，不修改 Pearl 环境。目的是真正启动被观察的模型，而不是只执行端口辅助函数；完成标准是在原生受限配置内通过子进程身份和模型健康检查。如果 JIT、缓存或 GPU 初始化与现有限制冲突，保留失败证据，不擅自放宽。

2. 用同一受控模型走 Gateway -> collector -> Unix 前端 -> SP1 -> Proxy，并执行故障和性能测量。Proxy 是返回客户正文前的验证入口；目的在于确认观察/策略/证明失败分别阻塞，且新隔离不会靠过高成本换取功能通过。完成标准是完整 HTTP 故障结果和同模型、同输入、同证明模式的性能门槛通过。

3. 固定当前源码、二进制、BPF、guest、verifier 和依赖文件到签名发布清单，并由客户离线重算摘要和重跑负面验证。离线（offline）是验证时不依赖供应商后台，意义是客户可自行复查。只有正式签名、完整真实模型验收和客户独立验证都完成后，才能发布 PRODUCTION_ACCEPTANCE: PASS。

参考来源：

- systemd v255 官方源码的 PrivateNetwork 文档：https://github.com/systemd/systemd/blob/v255/man/systemd.exec.xml
- 固定 SGLang 0.5.19 源码：https://github.com/sgl-project/sglang/blob/v0.5.19/python/sglang/srt/utils/network.py
- IPv6 读取长度依据：构建环境 /usr/include/bpf/bpf_core_read.h 的 ___read 和 BPF_CORE_READ_INTO 宏，以及上述真实 IPv6 矩阵。

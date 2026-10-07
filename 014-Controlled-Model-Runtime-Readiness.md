受控真实模型运行前提与阻塞说明
日期：2026-10-07

1. 结果

结果是：隔离检查通过，真实模型生产验收仍然阻塞。

collector 是观察内核事件的独立进程；worker 是执行模型推理的进程及子进程。SP1 对提交的审计输入生成可验证证明，不负责发现真实事件。fixture 是只输出固定元数据的测试替身，不是模型。systemd 是 Linux 后台服务管理工具，负责按指定身份和限制启动进程。

本轮未修改网络权限，未安装或启动外部模型服务，未调整共享主机的 swap、GPU 功率或 Pearl 工作负载。实验单元已停止，共享实验锁已释放。内核观察与 SP1 组件结果仍以 013 系列为准；014 系列不替代真实模型、完整 HTTP/SP1 故障、性能或客户独立验收。

```text
+-----------------------------+--------------------------+
| Check                       | Result                   |
+-----------------------------+--------------------------+
| Native worker-profile probe | SANDBOX_CONFIRMED        |
| IPv4 / IPv6 socket creation | denied, errno 97         |
| Unix socket creation        | allowed                  |
| Worker capabilities         | all four masks zero      |
| Writable executable mapping | denied, errno 13         |
| SGLang default port helper  | denied, errno 97         |
| Windows Python tests        | 147 pass + 4 Linux skips |
| WSL virtualenv Python tests | 151 pass                 |
| Native real model inference | NOT EXECUTED             |
| Production acceptance       | BLOCKED                  |
+-----------------------------+--------------------------+
```

原生检查时间为 2026-10-07 09:00:26 UTC，即北京时间 17:00:26。主机为 Ubuntu 24.04.3、kernel 7.0.0-31-generic、RTX 5090。原始记录：014-Machine2-Runtime-Preflight.json。

原始记录中的 source_revision 是上一版已发布基线 f14d7b5；probe_sha256 标识当次工作区探针脚本。原生目录只保存探针与网络辅助源码，不是新的 collector 构建或签名发布包。正式发行身份仍需独立发布清单。

2. What：本轮检查什么

运行前提检查（preflight）确认软件和安全约束能否共存，而不是执行客户请求。它类似检查发动机能否装进车架，不能当成车辆通过道路验收。

新增 scripts/check_controlled_runtime.py。普通模式只读取 Python 软件包版本、有限大小的 SGLang 源文件和模型目录布局；不导入引擎、不执行推理、不验证权重完整性、不采集请求或响应正文。即使软件和文件都存在，仍保持 BLOCKED、production_usable=false、inference_executed=false。

隔离探针（sandbox probe）只检查当前 Linux 进程的非 root 身份、四组内核权限位、禁止提权、系统调用过滤、socket 创建和可写可执行内存映射。它不绑定端口、不连接目标、不发送网络流量、不执行 GPU 工作。

内核（kernel）是操作系统直接管理进程和设备的部分。程序通过系统调用（system call）请求它创建连接、写文件等；过滤意味着内核拒绝不允许的请求。capabilities 将管理员权限拆成独立权限位，本次 worker 四组权限位为零。可写可执行内存映射是一块内存同时能写入新数据又能作为 CPU 程序执行；探针只申请权限，不执行机器码。

SANDBOX_CONFIRMED 只表示被测限制生效，不代表完整 systemd 配置、collector-worker 生命周期或模型执行已验收。GPU 设备文件权限可读写也不等于 CUDA 已初始化。

Machine2 系统 Python 3.12.3 未找到 sglang、torch、transformers、fastapi、httpx、pyzmq、uvicorn；已检查的项目模型位置未准备好。这是对所检查解释器与项目目录的结论，不是对共享主机全部环境的穷尽搜索。

WSL 已有 SGLang 0.5.19、Torch 2.13.0、Transformers 5.5.4 和开发用 Qwen2.5-0.5B-Instruct。版本和四个源码摘要见 014-WSL-Runtime-Preflight.json；它仍不是生产观察主机。

3. Why：为什么原方案停住

socket 是程序之间通信的入口。Unix 域 socket（Unix domain socket，AF_UNIX）通过本机路径通信，例如 worker.sock，不需要 IP 地址。IP socket（AF_INET / AF_INET6）通过 IPv4 / IPv6 地址和端口通信，现有 SGLang 默认 HTTP 服务与启动协调需要它。

回环地址（loopback）如 127.0.0.1，表示通信回到本机，但仍属于 IP socket。只将 host 改成 127.0.0.1，不能让 AF_UNIX-only 配置接受它。

```text
Gateway -- Unix socket --> collector-owned worker
                                  |
                                  v
                          stock SGLang startup
                                  |
                                  v
                          IP socket requested
                                  |
                                  X
                    AF_UNIX-only filter rejects it
```

批准配置位于 observer_collector/systemd/zro-collector.service：

```text
RestrictAddressFamilies=AF_UNIX
NoNewPrivileges=true
MemoryDenyWriteExecute=true
```

第一行禁止创建 IP 通信入口；第二行阻止进程重新获得更高权限；第三行禁止同一内存既可写又可作为 CPU 指令执行。第三行不等于禁止所有 GPU 编译，本轮探针也不能判断完整 Torch/JIT 路径是否兼容。

已安装版本默认启动路径的证据：

1) http_server.py:2673 和 http_server.py:2727 的 uvicorn.run 调用传入 host、port，没有 uds 参数；ServerArgs 未声明 uds 字段。

2) server_args.py:4336 默认未指定 nccl_port 时调用 get_free_port；network.py:190 调用 try_bind_socket，而 network.py:158 尝试 IPv4 / IPv6 socket。

3) distributed/bootstrap.py:190 和 distributed/bootstrap.py:192 构造 TCP 初始化地址。进程协作初始化（distributed bootstrap）让模型内部进程找到彼此；单张 GPU 本身不保证默认初始化不会创建 IP 通信入口。

为避免把源码推断包装成模型启动，本轮只提取固定摘要的三个网络辅助函数，在原生受限进程中原样执行默认 get_free_port。结果 succeeded=false、errno=97，即 EAFNOSUPPORT（内核拒绝该通信地址类型）。JSON 明确标记 sglang_network_helper_only=true、sglang_package_imported=false、inference_executed=false。

原方案关于现有 SGLang 能直接满足 Unix-only 默认启动的假设不成立。不得伪造 --uds 参数、观察无关外部模型服务、把 fixture 当模型，或悄悄放宽网络限制来宣布通过。

源码指纹（source fingerprint）是代码内容的 SHA-256 摘要，类似文件身份证。已安装 network.py 摘要为 sha256:e5fa85f769b8d4cdfaddebf8944e4a1bdb92f11a8e2cdf62d2af58ba56906ae1。版本字符串不是完整供应链身份；四个源码摘要也不替代全部依赖锁定和发行包签名。

官方对应版本参考：
https://github.com/sgl-project/sglang/blob/v0.5.19/python/sglang/srt/entrypoints/http_server.py
https://github.com/sgl-project/sglang/blob/v0.5.19/python/sglang/srt/server_args.py
https://github.com/sgl-project/sglang/blob/v0.5.19/python/sglang/srt/utils/network.py

实际测量依据是安装文件的摘要与行号，不宣称本地 wheel 与 Git 源文件逐字一致。

4. How：如何复查

先激活目标 Python 环境，再运行普通模式：

```text
python scripts/check_controlled_runtime.py --model-dir MODEL_DIR --report runtime-preflight.json
```

python 是被检查的解释器；脚本是元数据入口；--model-dir 指向实际开发模型目录；--report 保存元数据 JSON。MODEL_DIR 需要替换，不是字面目录名。预期退出码为 2，表示这不是生产通过证书。

在已有批准的原生隔离单元内运行：

```text
python scripts/check_controlled_runtime.py --sandbox-probe
```

--sandbox-probe 检查当前进程继承的限制，不修改配置。匹配被测限制时退出码为 0，输出 SANDBOX_CONFIRMED。普通终端通常不匹配，不应降低配置或篡改结果来获得通过。

本次单元以 zro-collector / zro-gateway 运行，空 capabilities、AF_UNIX、禁止提权、禁止可写可执行映射、只读系统和不可见用户目录。属性在进程仍存活时回读：LoadState=loaded、User=zro-collector、Group=zro-gateway；进程 UID=997、GID=983。完整配置见原始 JSON。

014-Machine2-Runtime-Preflight-Initial.json 保留首轮记录：检查器将内存映射 EACCES=13 错当失败，并在短命单元卸载后读到默认属性；它不是有效配置验收。修复后接受 EPERM=1、EACCES=13 两种权限拒绝，仍拒绝 ENOMEM=12 等资源不足，避免把内存不足当安全限制生效。

014-Machine2-Runtime-Preflight-Timeout.json 保留中间工具超时：RemainAfterExit 配合 --wait 会等单元变为 inactive。最终实验移除该组合，在服务内读属性后结束。三个实验都停止自身单元并释放锁。

014-Development-Model-Files.json 是本地真实开发目录摘要：32 个文件、999605348 bytes。包含下载缓存元数据和本机来源路径，仅是目录快照，不是正式发布模型清单，不证明模型参与了当前 SP1 证明。正式清单仍需稳定文件集合、实际运行身份和客户请求绑定。

本轮 Windows 测试运行 151 项，147 项通过、4 项 Linux-only 跳过。WSL 使用已有虚拟环境（virtual environment，隔离的一套 Python 软件包）运行 151 项，全部通过。WSL 系统 python3 缺少 HTTP 依赖，首次运行 69 项、7 个导入错误；这是错误解释器选择，不是有效回归结果。最终环境为已有 venv-sglang，记录见 014-Local-Verification.json。

5. 需要授权的最小选择

推荐保留上游 SGLang，把内部 TCP 协作放进独立网络命名空间，而不是维护全面去网络化的引擎分支。此建议尚未实施；现有 AF_UNIX-only 配置保持不变。

网络命名空间（network namespace）类似进程组专用的虚拟网络房间，有自己的接口和路由。systemd 的 PrivateNetwork 创建默认仅有回环接口的房间；允许内部 TCP 不等于允许访问主机网络或互联网。无外部路由、命名空间身份、描述符继承与故障行为仍必须实测。

```text
Proposed only; NOT deployed

Gateway -- pathname Unix socket --> supervised Unix front end
                                              |
                   private network namespace  |
                   +--------------------------v----------+
                   | loopback TCP -> SGLang child tree    |
                   | no external interface / route       |
                   +-------------------------------------+

Collector observes the entire supervised tree.
An unrelated external SGLang server is NOT an alternative.
```

该建议改变已批准安全边界：内部需要允许必需的 IP socket，同时保留 Gateway 的 Unix 通信、collector 对整个模型树的归属、零 worker 权限与无外部网络访问。观察策略需要明确识别受控内部通信，不能将任意 IP 连接列入白名单。因此须明确授权后才修改 unit、启动方式和策略声明。

```text
+-------------------------+-----------------------+------------------------+
| Option                  | Main benefit          | Main cost / boundary   |
+-------------------------+-----------------------+------------------------+
| Private loopback (rec.) | Preserve stock engine | New isolation approval |
| Pure Unix engine fork   | Preserve AF_UNIX-only | Maintain upstream fork |
| Diagnostic-only SGLang  | No security change    | No strict guarantee    |
+-------------------------+-----------------------+------------------------+
```

纯 Unix 分支不只是改 HTTP 监听，还需处理内部初始化与进程组依赖、维护固定版本补丁并重新验收供应链。diagnostic-only 能展示模型输出，但不能向客户宣称严格零留存验证。

官方说明：
https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#PrivateNetwork=
https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#RestrictAddressFamilies=
https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#MemoryDenyWriteExecute=

可直接读取的固定版本官方文档源码（systemd v255）：
https://github.com/systemd/systemd/blob/v255/man/systemd.exec.xml

该参考解释配置语义，不代表当前主机的 systemd 发布物身份已完成供应链验签。

6. 客户意义与后续完成条件

客户得到的是阻止不兼容部署、开发模型文件或模拟输出被包装成生产证据。fail-closed 表示信息不完整就拒绝释放业务正文；当前不能绕过缺失的真实模型链路。恶意 root、GPU 残留、swap、崩溃转储、备份与侧信道等限制仍与 013 一致，本轮没有证明它们不存在。

Next steps

1) 获得隔离调整授权后，制作独立项目环境和 collector-owned 模型进程树。完成标准：外部网络不可达、Unix 响应来源归属正确、权限未增加、实际 SGLang 初始化与模型加载成功。GPU/JIT 若触发其他限制，保留失败证据并单独评估，不自动放宽。

2) 以真实模型和运行清单完成 Gateway、collector、SP1、proxy 的同一请求链。SP1 验证已提交的审计结论，不代替内核观察。完成标准：安全请求释放同一响应；写入、观察丢失、超时、重启与响应替换均按预期拒绝，而非仅运行元数据 fixture。

3) 做同模型同请求集的 30 次预热与 200 次有效性能比较，再完成签名发布和客户离线复验。完成标准仍是性能、故障、供应链和独立环境门槛全部通过。013 的轻量 fixture 性能失败、真正 ring buffer 饱和、正式密钥和客户环境输入，均未被本轮消除。

最终状态保持 PRODUCTION_ACCEPTANCE: BLOCKED；不宣称 IMPLEMENTATION_COMPLETE。

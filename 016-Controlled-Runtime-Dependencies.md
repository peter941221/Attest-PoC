016 - 受控模型依赖与原生环境推进

日期：2026-10-07。

结果：独立原生环境已安装、依赖一致性检查通过，模型全部十个文件摘要匹配，零权限 GPU 小矩阵实算通过；受限 SGLang 模型启动仍被 Gloo 网卡查询阻塞，生产验收未通过。本轮没有宣称 PRODUCTION_ACCEPTANCE: PASS，也没有放宽通信白名单。

1. What：这轮解决什么

推理运行环境（inference runtime）是模型执行所需的软件组合，主要包括模型服务 SGLang、张量计算工具 Torch 和模型加载工具 Transformers。独立虚拟环境（virtual environment）给这一组合单独的包目录，避免修改邻居 Pearl 的实验环境。

原生主机（native Linux host）是在实际 Linux 内核和显卡上运行，而不是把 WSL2 编译成功当成真实部署。本轮连接只使用已验证主机密钥的 SSH 命令行；所有原生操作持有共享非阻塞锁，锁忙时不会抢占其他实验。

Machine2 只读检查记录在 016-Machine2-Runtime-Preflight.json：Ubuntu 对应的 Python 3.12.3、CUDA 13.0.88、约 1.2 TB 可用磁盘、GPU 当时无计算任务。CUDA 是让软件调用 NVIDIA 显卡计算的工具链；这些静态信息只说明前置条件，不证明模型启动成功。报告也记录 swap 仍然启用，未被更改。

2. Why：不能从版本号猜兼容性

最初把 Torch 2.13.0 与 TorchAudio 2.11.0 版本号不同直接看成冲突，这是过早判断。已保留初始报告，后续用安装包实际声明和原生 pip 解析纠正，没有把原始失败删掉。

```text
[版本号码不同]
       |
       +-- 不等于 --> [已经存在依赖冲突]
       |
       v
[实际依赖声明 + 完整解析 + 真实启动]
       |
       v
[才有依据判断兼容性]
```

TorchAudio 是音频相关的软件包，不是本轮 Qwen 文本模型本身。该版本 Linux CPython 3.12 wheel 的 METADATA 没有 Requires-Dist 条目，不能凭空补出“它要求 Torch 2.11.0”。METADATA 是安装包里声明名称、版本和依赖关系的文件；wheel 是已经打包好、可安装的 Python 软件包。

本轮原生 pip 对 torch==2.13.0 和 torchaudio==2.11.0 的子集解析退出码为 0。这只说明该子集能解析，不证明整个 SGLang 依赖组合兼容，也不证明音频库能成功导入。

016-Machine2-Runtime-Resolution-Initial.json 保留旧检查器的误判文字，不能引用其 reason 作为已确认冲突；同一报告的 resolver.exit_code=0 是纠正该判断的原始证据。正确检查器输出见 016-Pinned-Dependency-Check.json：UNDECLARED_TORCH_COMPATIBILITY，production_usable=false。

新增 scripts/check_controlled_dependencies.py 和 17 个针对性测试。检查器读取有限大小的官方元数据；JSON 缺少声明时读取目标 Linux wheel，先校验摘要和大小，再在内存中读取元数据，不解压执行安装包。缺少声明不是“自动安全”，也不是“自动冲突”。

只读命令：

```text
python -m scripts.check_controlled_dependencies
```

python 是执行检查器的解释器；-m 表示运行仓库中的模块；最后的模块名是本轮只读声明检查入口。此命令不安装软件、不启动显卡、不观察内核，也不授权生产。输出 NO_DIRECT_CONFLICT 或 UNDECLARED_TORCH_COMPATIBILITY 只针对所检查的声明，完整安装和启动仍是独立步骤。

3. 第一次完整安装的实际失败原因

在受保护 /opt 版本目录内建立独立 venv，未修改 Pearl 已有环境，也没有使用 --no-deps 绕过依赖。仅从 PyPI 寻找二进制包的第一次完整安装返回：

```text
ERROR: Could not find a version that satisfies the requirement cuda-tile==1.6.0rc5 (from sglang)
ERROR: No matching distribution found for cuda-tile==1.6.0rc5
```

原始记录：016-Machine2-Full-Runtime-Install.json。这里的结论是“PyPI 的二进制候选没有这个版本”，不是“该版本在全球不存在”。

cuda-tile 是 NVIDIA 提供的 GPU 计算构件。查到该 PyPI 版本只发布了一个小型源码包，pyproject.toml 写明：

```toml
[build-system]
requires = ["wheel-stub"]
build-backend = "wheel_stub.buildapi"

[tool.wheel_stub]
index_url = "https://pypi.nvidia.com/"
```

stub 是下载入口，不是实际计算库。这里官方要求去 NVIDIA 的包索引取真正的 wheel；索引（package index）是列出可下载安装包的位置。只允许二进制的第一次尝试没有执行该下载入口，因而找不到版本。

4. How：保留版本、固定原始发布物

新增 observer_collector/controlled-runtime-requirements.txt。它保留 SGLang 0.5.19 和 cuda-tile 1.6.0rc5，用官方 NVIDIA wheel 的明确 URL 和 SHA-256，不把所有包搜索扩大到任意额外索引，不偷偷改用 rc8/rc10，也不绕过依赖检查。

```text
artifact: cuda_tile-1.6.0rc5-cp312-cp312-manylinux2014_x86_64.whl
sha256:   b74c20348210d2182cd998a0ecb60c518989a79b28592d72eb8294b38ddb93d7
target:   Linux x86_64 / CPython 3.12
```

SHA-256 是文件内容指纹；固定它的目的，是即使同名文件被换掉也不能悄悄安装另一个包。摘要取自官方发布索引，不等于该包已经通过独立源码安全审查。

文件还固定 FastAPI 0.136.3、HTTPX 0.28.1 和 Uvicorn 0.54.0。这些软件分别负责 HTTP 接口、请求传输和服务进程。该文件固定关键直接依赖；新增 controlled-runtime-linux-cp312.lock 固定实际安装的全部 203 个 wheel 来源和 SHA-256。传递依赖是直接依赖进一步需要的软件；锁文件防止下次安装悄悄取到另一组版本，但独立重建验收尚未执行。

真实原生重试结果独立记录在 016-Machine2-Fixed-Artifact-Install.json。它与首次失败分开，不能把历史失败重写成成功。该实验安装有明确时间上限，结束后释放共享锁；没有改变 CAP_BPF/CAP_PERFMON、MemoryDenyWriteExecute、私有网络边界、共享 swap 或 GPU 电源设置。

实际结果为 RUNTIME_INSTALLED，pip check 返回 No broken requirements found。016-Machine2-Installation-Graph.json 是原始安装报告的精简元数据表示，保留原始报告摘要、环境和全部 203 个包的来源/版本/摘要，不复制包的无关说明文案。原始报告在原生安装目录内未修改。

4.1 模型身份与 CUDA 实算

本地参考模型来自 Qwen/Qwen2.5-0.5B-Instruct，固定源码提交 7ae557604adf67be50417f59c2c2f167def9a775。慢速 SSH 大文件传输被主动停止；改在原生主机下载同一公开提交，并逐文件验证本地参考摘要。十个文件全部匹配，源数据见 016-Engineering-Model-Source.json，下载验证见 016-Machine2-Controlled-Model-Startup.json。

在四组 capabilities 都为零、NoNewPrivileges 与 MemoryDenyWriteExecute 仍开启、私有网络仍仅 lo 的配置内，Torch 2.13.0+cu130 / CUDA 13.0 在 RTX 5090 上完成 2x2 矩阵乘法并校验结果。capabilities 是按功能拆分的系统特权；这里四组都为零，表示模型探针没有内核管理特权。该结果是小矩阵 GPU 实算，不是 Qwen 推理、模型计算证明、VRAM 擦除或性能验收。

4.2 修复了实际缓存路径错误

首次实际启动链路导入 TorchVision，再导入 TorchDynamo；后者试图在受 ProtectHome 保护的 /home/zro-collector 创建缓存，抛出 PermissionError。TorchVision 是图像相关扩展，即使文本模型的公共工具导入也可能触发它；TorchDynamo 是把 Python 计算整理成可编译步骤的工具，导入时就可能初始化缓存，不必等到客户请求。

修复位置：inference_service/controlled_worker.py 的 child_environment 将 HOME、TORCHINDUCTOR_CACHE_DIR、TRITON_CACHE_DIR 固定到已批准的 /run/.../engine-cache；scripts/run_controlled_sglang.py 禁止前端创建源码字节码缓存。没有关闭 ProtectHome 或扩大写权限。新源代码放在独立 source-cache-v2 目录，原始失败快照保留。

根因证据：016-Machine2-Model-Startup-Diagnosis.json。修复后进入了后续通信初始化，证明最初的 /home 阻塞已越过，但整个模型仍未启动成功。

4.3 当前阻塞：不是 TCP 或 CUDA 不可用，而是网卡查询

Gloo 是 Torch 用来协调协作进程的通信库。它初始化时调用 getifaddrs 查询网络接口；当前 Linux 实现通过 Netlink 与内核通信。Netlink 不是外网接口，而是一种用户进程询问内核网络信息的通信方式；地址族（address family）白名单规定允许哪些通信种类。

原始错误见 016-Machine2-Model-Cache-Diagnosis.json：

```text
RuntimeError: ... gloo/transport/tcp/device.cc:186 ...
Address family not supported by protocol
```

未改变白名单的原生最小探针结果见 016-Machine2-Netlink-Readiness.json：

```text
+--------------------------+---------------------+
| 检查                     | 实测结果            |
+--------------------------+---------------------+
| IPv4 TCP socket          | 可创建              |
| IPv6 TCP socket          | 可创建              |
| AF_NETLINK / ROUTE socket | 拒绝，errno 97      |
| libc getifaddrs           | -1，errno 97        |
| worker 四组 capabilities | 全零                |
| 私有网络                 | 仅 lo，无外部路由   |
+--------------------------+---------------------+
```

观察器真实加载挂载成功，loader_ready=true；模型 worker_ready=false，production_usable=false。基线还有 background_activity、unclassified_write_descriptor、unsupported_mutation_syscall，均未被清除。基线是请求外活动的单独记录；不能把它默认解释成“无关”。启动日志标记/写入意图也不能被解读成泄露了客户正文：本轮根本没有提交推理请求，也没有生成或释放业务证明。

扩大地址族和覆盖范围是安全边界变更。本轮没有允许 AF_NETLINK，没有增加 CAP_SYS_ADMIN/CAP_NET_ADMIN，没有关闭任何保护，也没有给未观测事件补零。

推荐下一项需批准的扩展：保持私有 namespace、仅 lo、零 worker 权限，允许并观察仅本 namespace 的 NETLINK_ROUTE 接口查询；限定协议与操作，不宽泛放开所有 Netlink。与此同时仍需处理初始化和请求外活动的独立验收，不能靠清除 sticky error 获得通过。这项建议尚未实施，不保证一次扩展即可消除所有后续阻塞。

5. 与客户验真的关系

软件安装相当于组装汽车，受限启动相当于检查是否能在安全配置下发动，完整问答/故障/性能验收才是上路测试。下载到了正确零件，不代表整车已经合格。

缓存修复后的开发验证：Windows 共 188 个测试，182 个通过、6 个 Linux-only 跳过；WSL2 188 个通过。它们验证代码行为，不能替代原生模型启动，也不覆盖本轮尚未执行的完整真实模型验收。初始 186 个测试的报告继续保留，最终记录见 016-Final-Local-Verification.json。

本轮实验的所有自有服务已停止，最后的非阻塞共享锁释放成功。没有停止 Pearl 任务，也没有调整共享 GPU 电源、swap 或内核权限。

之前 013 的轻量 fixture 性能失败仍保留：p99 增量 +1681.60%，单逻辑核口径的 collector CPU 7.9619%。fixture 是测试观察机制的小进程，不是客户真实模型；该结果不能伪装成真实模型性能，也不能被新的安装/功能结果覆盖。当前真实模型性能尚未通过。

第三方网站是否有用、现有证明到底证明什么、客户如何避免把正文上传给验真网站，见 017-Customer-Third-Party-Verification.md。安装依赖没有改变证明范围：现有 SP1 guest 检查审计规则，不证明模型的所有数学运算。

6. Next steps

1. 在完整依赖一致的独立环境内启动受限模型。目的是发现真实 CUDA/JIT/权限问题；JIT 是运行时才编译所需计算代码的机制，可能触发缓存写入或可执行内存限制。完成标准是受控前端和它管理的模型子树通过身份、健康与原生观察检查。失败保留证据，不自动关闭安全限制。

   当前先需要批准仅本 namespace 的受限接口查询及观察覆盖扩展；不把这个选择包装成已实施的配置。

2. 用该真实模型走完整问答、证明和代理验真，随后测量相同模型与请求的观察开销。目的在于确认响应来自被观察的进程，且观察/策略/证明失败不会释放正文。完成标准是故障语义、真实 ring loss 和已批准的性能门槛通过；不以 SP1 耗时掩盖观察器成本。

3. 固定正式发布物与全部依赖，由客户独立运行离线验证器。目的在于让客户不用相信供应商后台也能重算结论。完成标准是受信任签名、公钥和程序身份的正常包通过、所有篡改拒绝；未完成这些门槛前不发布生产通过。

原始来源：

- SGLang 0.5.19 官方发布元数据：
  https://pypi.org/pypi/sglang/0.5.19/json
- TorchAudio 2.11.0 发布及 wheel 元数据入口：
  https://pypi.org/pypi/torchaudio/2.11.0/json
- cuda-tile 1.6.0rc5 PyPI 发布，包含源码包摘要和原始下载地址：
  https://pypi.org/pypi/cuda-tile/1.6.0rc5/json
- NVIDIA 官方 cuda-tile 索引，包含目标 wheel 与 SHA-256：
  https://pypi.nvidia.com/cuda-tile/
- Gloo 官方 TCP device 源码，包含 getifaddrs 查询；此链接用于解释机制，精确运行版本仍以原生诊断为准：
  https://raw.githubusercontent.com/pytorch/gloo/main/gloo/transport/tcp/device.cc
- glibc 2.39 Linux getifaddrs 实现，包含 Netlink 通信：
  https://raw.githubusercontent.com/bminor/glibc/glibc-2.39/sysdeps/unix/sysv/linux/ifaddrs.c

Zro-Attest PoC：进度评估、加固路线与待决策事项
日期：2026-10-06
状态：D1-D3 已于 2026-10-06 获批准；实施情况和剩余边界见第 9 节。

1. 结论与范围

已验证阶段的结果是好的：协议与受控运行验收通过；整体加固仍因完整独立观察器缺失而受阻。
下一阶段应先补齐证据完整性和真实观察，再增强稳定运行能力，而不是先增加展示功能。
本文件补充 docs/001-PRD.txt，不改变既有 P1-P8 完成定义。批准不等于全部完成，实际状态见第 9、10 节。

PoC（Proof of Concept，概念验证）用于验证技术路线能否成立，不等于生产安全保证。
当前成立的是“给定审计输入 -> 证明策略满足 -> 验证后释放响应”的受控链路。
尚未成立的是“真实请求的全部留存路径都被完整可信地观察，且数据无法被宿主保留”。

2. 进度与实际证据

2026-10-06 本轮对话前一阶段实际执行 python scripts/run_acceptance.py，退出码为 0。
入口：scripts/run_acceptance.py:35。文档整理阶段没有重新启动 GPU 模型服务。
以下为选取的原始输出片段，省略号表示略去动态编号或环境警告，不是完整日志归档。
这些输出用于分别确认测试通过、真实策略拒绝、容器写入边界，不用于证明观察者可信。

```text
Ran 35 tests
OK

safe    | PASS
disk    | REJECT
egress  | REJECT
logging | REJECT

SP1_READY: ... proof_system=sp1
SP1_REJECTED: ... guest rejected input with exit code 1

{"root_write_succeeded": false, "tmp_write_succeeded": true, "uid": 100}
ACCEPTANCE: PASS
```

```text
+----------------------------+------------------------------+
| Area                       | Evidence on 2026-10-06       |
+----------------------------+------------------------------+
| Python behavior tests      | 35 passed                    |
| Independent observer demo  | Safe pass; 3 violations deny |
| Real SP1 generation        | Safe input produces proof    |
| Real SP1 policy rejection  | Disk / egress / logging deny |
| Docker runtime boundary    | UID 100; root write denied   |
| Real SGLang / SP1 / proxy  | Historical success recorded  |
+----------------------------+------------------------------+
```

SP1 将程序执行变成可独立验证的证明；本项目被证明的程序检查审计计数，不直接观察操作系统。
SGLang 是运行模型、生成回答的服务。代理（Proxy）位于请求链路上，负责检查证据后再允许回答离开。
MEMORY.MD 的 Real SGLang and SP1 path 记录了 SGLang 0.5.19、Qwen2.5-0.5B-Instruct、
SP1 6.8.1 的真实成功链路，单次耗时 58.52 秒。这不能当作重复负载下的稳定吞吐量。
当前一键验收不重新启动真实 SGLang；真实模型路径仍需单独复验。

3. 当前可信边界

公开承诺（Public Commitment）是证明中能由验证器核对的正文，类似盖章证书上的内容。
审计摘要（Audit Summary）是观察结果的结构化记录。摘要指纹（Digest）是内容的数字指纹，
正文变化时重新计算的指纹应变化，但指纹不能保证原始记录真实。
独立观察者（Independent Observer）是被检查服务之外的记录员，减少服务自己填成绩单的问题。

```text
[Observer supplies facts] -> [SP1 checks supplied policy fields]
           |                              |
           |                              v
           |                    [Proxy checks proof + binding]
           |                              |
           v                              v
    Truthfulness gap             [Release response]

Proof validity != complete observation != absence of physical residue
```

独立进程不自动抵御恶意管理员。当前不承诺防御被攻陷的观察者、恶意 root 管理员、
交换空间、崩溃转储、GPU/驱动残留或硬件漏洞。

4. 优先加固的三个完整性缺口

4.1 时间字段未绑定进公开承诺

证据：proof_service/proof-types/src/lib.rs:27 的 PublicCommitment 没有 issued_at、expires_at；
proof_service/proof-host/src/main.rs:125 的验证比对不含时间；
proof_service/proof-program/src/main.rs:29 提交其他字段，没有检查时间窗口。
代理却读取外层 bundle 时间。proxy/verifier.py:106 的原始代码展示了信任入口：

```python
issued_at, expires_at = bundle.get("issued_at"), bundle.get("expires_at")
```

推论：仅修改外层时间不会触发当前公开承诺的时间字段比对。
这不等于任意请求都能重放，因为请求绑定仍存在；但外层有效期没有获得相应密码学保护。
建议把时间纳入公开承诺，在被证明程序中检查窗口，在 Rust 验证器中逐项比较。
证明程序没有可信现实世界时钟，当前时间与过期判断仍由代理依据本地时钟执行。

zro_attest/binding.py:11 设置有效期为 60 秒，证明已有几十秒耗时记录。
应分别定义请求等待期限与证明接受期限，不能用拉长有效期代替性能修复。
起算点和具体时限在协议设计时确定，本评估不随意指定数字。

完成标准：外层时间篡改被拒绝；非法窗口被拒绝；慢证明和临界过期行为有明确测试。
同时复核 audit_digest：当前被证明程序接收并提交调用方提供的指纹，未重新计算。
若用它承诺完整摘要，应明确编码并验证内容与指纹的对应关系。

4.2 响应正文未绑定

证据：inference_service/service.py:25 单独处理 response_body；
proof_service/proof-types/src/lib.rs:27 无响应指纹；proxy/verifier.py:76 不接收响应正文。
建议增加响应承诺（Response Commitment）：将回答指纹放入证明，代理重新计算后比较。
请求已有请求承诺（Request Commitment），即请求与一次性挑战的联合指纹；响应需对称约束。
一次性挑战（Nonce）是本次请求的随机值，类似本次取件凭条，用于防止接受不对应的旧证据。

需明确指纹覆盖规范化 JSON 内容还是原始 HTTP 字节。
规范化（Canonicalization）指双方按相同规则排序与编码，避免同一内容算出不同指纹。
推荐先覆盖客户端实际收到的非流式 JSON 内容，Python/Rust 使用统一规则和测试向量。
测试向量是确定输入及其预期结果；浮点数、Unicode、重复键和代理序列化差异要明确处理或拒绝。

完成标准：保留合法证明和头字段，仅替换回答必须拒绝；跨语言正常响应验证通过。
这证明回答与证书对应，不证明模型按声明算法执行了推理。

4.3 mock 被标为 verified

mock 是模拟数据，只能检查流程一致性，不是密码学证明。
证据：proxy/app.py:69 分别检查 SP1 与 mock，但 proxy/app.py:76 对两者返回相同标签：

```python
"X-Zro-Verification": "verified",
```

建议严格模式（Strict Mode）仅接受指定真实证明；演示模式显式开放 mock，使用诊断标签。
完成标准：严格模式拒绝 mock、pending、未知版本和缺失证明；演示模式不返回 verified。

5. 接近生产的功能路线

5.1 真实请求的独立观察

inference_service/service.py:25 默认使用 audit_overrides_from_env()，
inference_service/app.py:90 的正式 HTTP 调用没有传入外部观察结果。
audit_harness/collector.py:55 统计临时目录最后留下的文件，并读取 zro-egress 标记。
没有标记不等于没有网络行为，写入后立即删除也可能不出现在最终文件清单。
建议先验证 Linux 观察能力，再接真实模型请求，不提前承诺某个工具一定可行。

```text
[Request + session ID]
          |
          v
[Start independent observer]
          |
          v
[Run actual SGLang request]
          |
          v
[Finish observation + check completeness]
          |
          v
[SP1 proof] -> [Proxy verifies] -> [Release response]
```

候选为 auditd 或 eBPF：前者记录指定范围的系统审计事件，后者在内核事件处运行受限制的小程序。
系统调用（System Call）是程序请求操作系统写文件、连接网络等操作的入口。
工具名称不等于完整覆盖；范围需包括目标进程、子进程和实际模型服务，而非仅观察网关。
建议第一版单租户、一次一个被观察请求，或使用可明确归因的隔离运行单元。
租户（Tenant）是不同客户；事件归因（Attribution）是确认某事件属于哪个请求。
共享模型服务并发时，不能仅凭进程编号宣称请求级精确归因。

完成标准：真实写入后删除及违规网络连接都被识别；观察者死亡、事件丢失、时间段未覆盖、
无法归因都不可验证，不把缺失证据记为零违规。观察记录需绑定请求和策略版本。
独立签名记录也不能自动证明内容真实或记录完整。

5.2 模型与运行身份

inference_service/app.py:92 使用 sha256:model、sha256:runtime 占位字符串。
清单（Manifest）是文件和配置的目录，指纹用于检查声明版本是否变化。
建议接入现有清单工具，由代理从独立配置读取允许的指纹，严格模式缺配置即拒绝启动。
完成标准：改变模型文件或关键配置后旧配置拒绝；缺配置不回退到占位值。
清单匹配不证明运行服务实际加载这些文件。大模型启动校验成本应测量，不默认逐请求读取全部模型。

5.3 有界并发与取消

inference_service/app.py:90 在异步 HTTP 处理函数中同步证明；zro_attest/proof_cli.py:24 等待子进程。
建议专用执行单元和有界队列（Bounded Queue）：固定数量任务排队，像有限座位的候诊室。
不默认引入外部队列服务或持久化正文；等待和执行分别限时，断开或超时后取消并清理。
需验证取消 WSL 启动器是否真正终止 Linux 证明进程。
完成标准：长证明不阻塞健康检查；过载明确拒绝；取消不留下孤儿进程或无限内存增长。

5.4 数据生命周期与资源边界

生命周期（Lifecycle）是数据进入、使用、等待到释放的全过程。
回答等待证明也占用内存，应有容量、期限与成功/失败/取消清理规则。
inference_service/app.py:47 的证明缓存是进程内字典，清理主要由后续请求触发。
多进程部署可能无法从另一进程取到证明；第一版明确单进程限制或另行设计共享方式。
建议主动过期清理；日志仅保留必要状态和耗时，不保存正文或未经审查的完整异常输入。

交换空间（Swap）把内存搬到磁盘；崩溃转储（Crash Dump）可能保存故障时的内存。
GPU KV cache 是模型保留的生成中间数据；关闭跨请求复用不等于擦除全部显存。
scripts/check_docker_runtime.py:46 目前只覆盖非 root、只读根目录和可写临时内存目录。
建议另验内存、进程数、交换空间、崩溃转储、必要权限和允许的网络目的地。
网络限制必须保留实际模型服务连接，不能封禁全部网络后声称真实链路可运行。

完成标准：内存耗尽、进程被杀或请求取消时无意外正文日志和持久文件；报告列出未覆盖的残留。
释放 Python 引用不等于物理内存擦除。Docker 内存与交换空间关系参考官方文档：
https://docs.docker.com/engine/containers/resource_constraints/

5.5 故障演练与可信验收报告

故障注入（Fault Injection）是主动制造超时、退出或数据损坏，检查系统是否按约定拒绝。
scripts/run_sp1_external_demo.py:50 把 ProofCliError 或 ValueError 归为拒绝，
违规场景可能把环境故障当作负例成功。今天日志有 guest exit code 1，但脚本分类仍需加固。
安全阻断与正确识别违规是不同验收结论。

```text
+---------------------+------------------------------------+
| Result              | Meaning                            |
+---------------------+------------------------------------+
| POLICY_REJECTED     | Expected policy violation detected |
| BACKEND_UNAVAILABLE | Proof backend could not run        |
| TIMEOUT             | Work exceeded its time budget      |
| INVALID_PROOF       | Cryptographic verification failed  |
| OBSERVATION_UNKNOWN | Evidence coverage is insufficient  |
+---------------------+------------------------------------+
```

建议测试证明超时/损坏、观察者退出、模型服务失败、正文替换、时间篡改和请求取消。
报告保存版本、非敏感配置、阶段耗时、失败类别与覆盖边界，不保存正文或未经审查的原始输出。
完成标准：负例因预期原因失败，工具不可用不能记为策略测试通过。
性能测试分开推理、观察、证明、验证、总耗时，并使用多次独立请求；
反复验证同一证明的计时不是新请求的端到端性能。

6. 暂缓功能

流式输出（Streaming）在最终证明前发送回答，与当前验证后释放的目标冲突。
第一版继续非流式；分块证明或更弱保证另行设计批准。
持久化任务队列和正文数据库新增留存路径，不默认引入。
Kubernetes 集群、多租户计费、复杂控制台和更多模型不能填补当前证明与观察缺口，不优先。

可信执行环境（Trusted Execution Environment, TEE）依靠硬件隔离保护运行过程；
远程证明（Remote Attestation）让远端检查硬件环境身份和状态。
它们改变部署和信任假设，应独立评估，不默认引入供应商或付费服务。
认证（Authentication）确认调用者身份，授权（Authorization）限定允许的操作。
第一版仍限定本地受控使用；外部试用前需单独设计认证、加密传输和访问边界。

7. 已批准的实施决定

2026-10-06：项目负责人明确同意 D1-D3 全部按推荐方向推进。
此批准不包含自动安装观察工具、扩大内核权限或擅自停止既有模型服务。

D1. 协议升级与严格模式

推荐：设计新协议版本（拟 v0.4.0），增加响应承诺与时间绑定；严格路径仅接受新版真实证明。
旧版保留为显式隔离的演示/兼容路径，不静默降级。旧证明缺字段，不能宣称具有新保证。
影响：Python/Rust 协议、被证明程序、验证器、测试、信任配置一起更新；程序身份也会变化。
替代：先只修标签与报告，暂留 v0.3.0；改动小，但完整性缺口仍在。
批准结论：新严格路径不接受旧证明，旧版仅用于明确的演示兼容。

D2. 真实观察架构试验与归因范围

推荐：现有 WSL2/Linux 环境先做观察可行性试验，再接真实 SGLang；一次一个被观察请求。
先确认真实事件可见，不承诺共享模型服务下的并发精确归因。
影响：初期吞吐量有限；工具可能需要内核权限，须单独说明并批准，不能默认扩大权限。
替代：本轮只做协议和运行加固，继续明确审计来源未完整验证。
批准结论：进行受限观察试验；具体工具及额外权限在可行性结果后另行确认。

D3. 下一阶段交付范围

推荐：本地受控、单租户、非流式原型；不持久化正文、不引入外部服务、不公网部署。
用最小范围验证证据链及异常处理，避免产品化功能掩盖安全边界。
影响：不是外部试用产品，仍不防恶意宿主或硬件残留。
替代：若必须外部试用，先另列认证、授权、传输保护、租户隔离、配额和部署方案。
批准结论：先交付本地受控加固原型，不直接进入外部试用。

8. 实施顺序与 Next steps

```text
[Approve D1-D3]
      |
      v
[Protocol integrity + strict mode]
      |
      v
[Real observation feasibility + identity checks]
      |
      v
[Bounded execution + lifecycle cleanup]
      |
      v
[Fault matrix + repeatable report]
```

1. D1-D3 已确认；对照批准范围实施，不将尚未批准的工具安装、权限提升或模型重启混入本轮。
   完成标志是实际交付有证据，并明确区分已实现能力和仍受阻的观察能力。

2. 批准后设计字段和跨语言编码，再实现时间/正文篡改与 mock 降级测试。
   用户获得本次请求与实际回答的完整绑定；完成标志是真实证明正例通过、相关负例准确拒绝。

3. 验证真实观察，再补队列、取消和生命周期管理。重复执行正常与故障请求，
   用户获得明确覆盖与限制报告；完成标志是缺证据不通过、资源有界、失败原因可区分。


9. 已实现的加固与剩余阻塞

9.1 协议与模式

v0.4.0 已实现：请求、响应指纹、完整版本化审计输入和时间窗口绑定。
Rust 被证明程序重新计算审计指纹，而不是直接信任调用方给出的字符串。
Rust 验证器将证明内的时间、响应指纹与外层字段逐项比较。
证据：zro_attest/audit_v4.py、proof_service/proof-types/src/lib.rs、proof_service/proof-program/src/main.rs。

代理与服务默认严格模式。旧 v0.3.0 mock 仅在显式 ZRO_MODE=diagnostic 时开放，
返回 diagnostic 标签；严格模式拒绝旧证明及模拟证明，不静默降级。
verified 只表示本次证明及绑定检查通过，不表示宿主、观察者或硬件残留获得了无条件安全保证。
证据：proxy/app.py、proxy/verifier.py、inference_service/app.py。

严格代理还登记已经使用的 nonce：同一凭条重复使用返回 HTTP 409。
登记上限 128 项，内存中保留 600 秒，覆盖最长请求执行 300 秒加证明有效期 300 秒。
登记主动过期，不写数据库；即使某次尝试失败，重试也应生成新的随机 nonce。
这是单进程内的防重放措施，进程重启不保留登记，客户端始终必须生成新挑战。

严格 HTTP 服务必须配置真实文件清单、SP1 命令、SGLang 和独立观察 provider。
provider 是由部署方配置的观察实现，不是 HTTP 客户端上传的一份“安全声明”。
当前尚无完整 Linux 实现，因此默认严格服务拒绝启动；绕过启动生命周期的调用仍拒绝请求。
缺失观察、事件丢失、请求/响应绑定不符或计数缺失都不能变成零违规。
证据：audit_harness/provider.py、tests/test_hardening.py、tests/test_strict_integration.py。

9.2 编码规则与时间预算

响应使用项目明确命名的 zro-response-v1 编码，不宣称遵循某个未实现的 JSON 规范。
JSON 是传递对象键值和数组的文本格式，例如一个回答对象中有 choices 字段。
Python 网关和代理计算响应指纹；Rust 绑定这个指纹，不重新解析响应 JSON。
域前缀为 ASCII zro-response-v1 加一个零字节，之后递归编码 JSON 值：

```text
+------------+----------------------------------------------+
| JSON value | Encoding                                     |
+------------+----------------------------------------------+
| null       | n                                            |
| boolean    | t or f                                       |
| integer    | i + byte length (u64 BE) + decimal ASCII     |
| float      | d + IEEE-754 binary64 BE                     |
| string     | s + byte length (u64 BE) + UTF-8 bytes       |
| array      | a + item count (u64 BE) + encoded items      |
| object     | o + key count (u64 BE) + sorted keys/values  |
+------------+----------------------------------------------+
```

BE（Big Endian，大端序）表示高位字节在前。例如计数 3 用八个字节表示为 00 00 00 00 00 00 00 03。
u64 是不允许负数的 64 位整数。UTF-8 是将文字变成字节的编码，字节长度不一定等于字符数。
IEEE-754 binary64 是浮点数的 64 位表示；这里保留数值类型差异，1 与 1.0 的指纹不同，
正零与负零也不同。对象键按 Unicode 码点排序，JSON 字段顺序不影响结果。
非有限数字、非法 Unicode、重复 JSON 键和过大正文被拒绝。
证据：zro_attest/canonical.py 与 tests/test_hardening.py。

审计指纹使用 zro-audit-v4 加零字节作为域前缀，随后按以下固定顺序编码。
字符串是八字节长度加 UTF-8，计数是八字节大端整数，布尔值是单字节 0 或 1：

```text
Strings:
  session_id -> model_manifest_digest -> runtime_manifest_digest
  -> nonce -> request_commitment -> response_commitment -> policy_version

Counters:
  issued_at -> expires_at -> persistent_disk_writes
  -> network_egress_total -> network_egress_allowed -> network_egress_violations

Flags:
  request_body_logged -> response_body_logged
```

audit_digest 本身不放进自身计算。Python 与 Rust 使用相同固定向量验证编码一致。
有效期从审计输入准备时起算，最大 300 秒，包含证明耗时；代理验证结束后再次检查过期。
HTTP 证明进程默认 240 秒，独立 CLI 演示默认 300 秒；HTTP 执行最长 300 秒，排队等待最长 10 秒。
正文接收另限 10 秒，半截请求超时返回 HTTP 408。这些上限不相加，最先到期的约束决定停止时点。
这些是不同层的上限，不是承诺每次证明都能在 240 秒内完成。

9.3 运行与内存边界

一次执行一个请求，最多四个请求等待；本阶段运行一个应用 worker。
worker 是一个独立服务进程，多 worker 会拥有不同缓存及观察范围，当前不支持该部署方式。
health 当前反映配置就绪，不是一次完整推理与证明成功的实时依赖探针；这些容量限制也不是公网防滥用保证。
证明调用为异步子进程，允许健康检查继续响应；取消/超时会清理本进程创建的执行组。
严格 HTTP 路径要求证明工作在 Linux 原生执行，不允许经 Windows WSL 启动器来承诺进程树取消。
独立 CLI 演示仍可从 Windows 直接调用 WSL；该兼容路径不提供相同取消保证。

请求和回答正文限制为 2 MiB；证明 CLI 输入/输出上限 32 MiB，诊断错误流上限 64 KiB。
MiB 是 1024 * 1024 字节的容量单位。证明缓存同时限制条目数和 32 MiB 的编码内容预算，
主动过期并在关停时释放引用；该预算不是 Python 对象实际内存总占用测量。
正文不持久化，不把原始证明进程错误流直接回传客户端；释放引用不等于物理擦除。
证据：zro_attest/runtime.py、zro_attest/http.py、zro_attest/proof_cli.py。

模型清单核对真实文件内容、大小、目录覆盖、路径边界和文件树指纹；生成路径统一使用正斜线。
运行清单仍是部署策略声明，不是已观察到交换空间关闭的证据。部署位置变更时需重新生成本地清单。

容器检查已扩展到 128 MiB 内存、64 个进程、禁止新增权限、删除附加能力、无交换空间、
禁止崩溃转储和无外部网络。这是小型容器边界探针的实测，不能外推为 GPU 服务的部署验证。
其中无网络只用于探针；真实链路必须单独允许必要的模型服务连接。
证据：scripts/check_docker_runtime.py 与 tests/test_docker_runtime.py。

9.4 故障分类与实际验收

策略拒绝必须同时有结构化 POLICY_REJECTED 和专用退出码 3；证明无效需有 INVALID_PROOF 和退出码 4。
普通进程崩溃、工具缺失、超时或输出超限不能被负例验收当作成功拒绝。
单独的 ready 字符串也不够：服务比对原输入绑定，代理要求独立验证器确认相同 proof_id。

scripts/run_hardening_acceptance.py 使用真实模型回答、受控审计数字、真实 SP1 证明与验证器，
该脚本的模型/运行指纹也是受控测试值，不验证模型加载身份或实际运行配置。
再测试修改时间、请求/响应/审计指纹、旧版本、损坏证明、正文替换和 guest 策略负例。
guest 是被 SP1 证明的程序，不是操作系统观察者。该脚本用 --execute 直接检查它拒绝违规输入。
结构化结果存于 004-hardening-results.json，不保存请求/响应正文或完整证明。
即使协议验收 PASS，整体仍报告 BLOCKED_OBSERVER 并退出 2，不声称完整真实观察已经通过。

ASGI 集成测试使用测试观察者及假证明命令验证接口、并发和取消合同；
ASGI 是 HTTP 服务器与 Python 异步应用之间的调用接口。它们不替代上述真实 SP1 验收。
真实命令路径与合成测试路径在报告中必须保持区分。

9.5 真实观察的可行性结果与安全提示

003-observer-feasibility.json 记录了早期只读可行性结论；它仍然是 OBSERVATION_UNKNOWN。
随后在不增加内核能力、不修改 ptrace_scope 的条件下，恢复了一个只监听 127.0.0.1 的 SGLang 进程，并完成了一次真实请求。
IO 计数是进程读写总量，不说明写入路径、网络目的地或内容；零 write_bytes 不能升级成完整安全证据。
因此观察结果是 OBSERVATION_UNKNOWN，而不是“没有违规”。整个试验没有提升权限或修改内核设置。

scripts/run_sglang_wsl.sh 固定了 CUDA 13.0、RTX 5090 的编译架构和 Torch-native attention；这解决了运行时启动问题，但不改变观察边界。
005-strace-probe-results.json 记录了可重复的五案例诊断矩阵：safe 无误报，disk、network、logging、child 分别被识别。
strace 只记录自己启动进程的系统调用元数据；它不能证明请求边界内的全部行为，也不能证明没有写入、没有 GPU/内存残留或没有恶意高权限管理员。
因此这组结果是 DIAGNOSTIC_MATRIX_PASS，而不是 COMPLETE_OBSERVATION_PASS。
WSL 宿主仍存在交换空间；容器探针内禁止 swap 不等于宿主或模型服务已禁用 swap。

当前 provider 在任何情况下都返回 complete=false。即使 trace 没有解析错误，也不能把“解析干净”当成“覆盖完整”；严格服务仍必须拒绝启动或拒绝释放。
request marker（请求标记）只是外部 bookkeeping（外部记账），不是 tracee（被跟踪进程）可信地产生的边界证据。
ptrace 是操作系统的进程跟踪接口；当前限制意味着不能默认附加到任意既有模型进程。
strace 不是最终生产信任根，也不意味着 GPU 内存与恶意管理员问题已解决。
Linux 官方 Yama 文档说明 ptrace_scope=1 的父子关系限制；能否覆盖模型子进程仍需实际试验：
https://docs.kernel.org/admin-guide/LSM/Yama.html

实施后的 Next steps

1. 把 strace 诊断证据接入实验报告，而不是接入严格授权路径。完成标志是 safe/违规/超时/截断四类结果都能区分。

2. 设计真正的 request-scoped complete observer（请求级完整观察器）：必须能证明开始/结束边界、事件覆盖、丢失检测和 response binding（响应绑定）。
   完成标志是正常请求完整覆盖、违规或观察中断准确拒绝，不再把接口测试当成真实采集。

3. 在完整观察器具备后，再重跑严格端到端验收，并单独评估吞吐量和部署范围；宿主信任、交换空间、GPU 残留及物理擦除仍需单独建模。

10. 2026-10-06 最终验证记录

结果：已实现部分通过验证，整体仍为 BLOCKED_OBSERVER。下表区分不同验收范围，不能将它们合并成生产保证。

```text
+----------------------------+---------------------+---------------------------+
| Check                      | Result              | Scope                     |
+----------------------------+---------------------+---------------------------+
| Windows Python suite       | 89 passed           | Behavior + adapter tests  |
| Linux/WSL Python suite     | 89 passed           | Native process cleanup    |
| Rust shared-type tests     | 4 passed            | Encoding + policy         |
| Rust formatting check      | PASS                | Stable rustfmt            |
| SP1 release host build     | PASS                | Succinct toolchain        |
| v0.4 protocol matrix       | 13 cases passed     | 1 safe + 12 rejections    |
| Controlled P8 acceptance   | ACCEPTANCE: PASS    | Probes + SP1 + Docker     |
| Complete runtime observer  | BLOCKED_OBSERVER    | Not implemented/installed |
+----------------------------+---------------------+---------------------------+
```

最新完整 P8 输出片段如下，证明新的代码和容器包装通过原有受控边界，不证明 GPU 服务整体无留存：

```text
Ran 89 tests
OK
SP1_READY: ... proof_system=sp1
POLICY_REJECTED: Proof CLI rejected input
application_version=0.4.0 uid=100 memory_limit=134217728
swap_limit=0 pids_limit=64 core_limit=0 capabilities=0000000000000000
root_write_succeeded=false tmp_write_succeeded=true tmp_mount_type=tmpfs
network_interfaces=[lo] no_new_privileges=1
ACCEPTANCE: PASS
```

容器行是对原始 JSON 的字段摘录。core_limit=0 是本进程配置，不是宿主所有崩溃收集器都已关闭的证明。
.dockerignore 只发送运行包作为构建上下文，不发送根目录私有文档、Rust 编译输出或证明报告。
应用模块导入与版本也在容器中检查；完整严格 HTTP 启动仍受独立观察器缺失限制。

真实模型回答和真实证明矩阵的最新结果见 004-hardening-results.json。
本次从 Windows 直接调用 WSL Linux 二进制，验证了 --verify/--execute 参数传递，不经 bash -lc 包装。
机器沿用现有 RTX 5090 模型服务，SP1 使用 CPU 后端与固定 6.8.1 SDK。
这是单次验收计时，不是负载或前后性能比较；审计输入和模型/运行指纹使用受控测试值。

```text
+------------------------+----------------+--------------------------------+
| Stage                  | Measurement    | Meaning                        |
+------------------------+----------------+--------------------------------+
| Real model response    | 0.129 seconds  | Direct local SGLang call       |
| Proof generation       | 40.226 seconds | Real SP1 bundle                |
| Independent verify     | 17.647 seconds | Separate Rust verifier call    |
| Full tamper matrix     | 201.345 seconds| All 13 acceptance cases        |
| Serialized proof size  | 2,779,502 bytes| Binary proof, before Base64    |
+------------------------+----------------+--------------------------------+
```

201.345 秒是整套验收，不是单请求延迟。Base64 是把二进制转为可放进 JSON 的文本编码，
文本通常比原始字节长；proof_size_bytes 记录原始证明大小。不能把独立步骤简单相加当成已测 HTTP 链路。

复现命令与含义

1. python -m unittest discover -s tests -q
   python 启动解释器，-m 调用 unittest 测试模块，discover 搜索测试，-s tests 指定目录，-q 仅输出摘要。
   Windows 与配置好同样依赖的 Linux/WSL 均已执行；预期 89 passed，失败不能继续当成完成。
   验证时还使用 -W error::ResourceWarning，将未关闭管道等资源警告提升为错误。

2. cargo +stable test --locked --manifest-path proof_service/Cargo.toml -p proof-types
   cargo 执行 Rust 测试，+stable 使用含 rustdoc 的工具链，--locked 禁止改依赖锁文件，
   --manifest-path 指定工作区，-p 只选择共享类型包。预期四个单元测试通过；不替代真实证明验收。

3. python scripts/run_acceptance.py
   python 执行 P8 编排脚本，依次测试 Python、便携观察探针、真实 SP1 与 Docker 边界。
   预期 ACCEPTANCE: PASS；该 PASS 的范围仍是受控 PoC，不包含完整真实模型观察。

4. python scripts/run_hardening_acceptance.py --sglang-url http://127.0.0.1:30000
   python 执行新版真实证明矩阵，--sglang-url 指定本机模型服务而非远程供应商。
   预期 PROTOCOL_ACCEPTANCE: PASS，但当前整体 BLOCKED_OBSERVER，脚本退出 2。
   退出 2 不能在发布自动化中当作整体成功；结果默认写入 004-hardening-results.json，不保存正文与完整证明。

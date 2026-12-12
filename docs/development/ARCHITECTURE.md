# Solaris Core 架构与模块契约

状态：当前开发规范；实现进度见 [开发计划](DEVELOPMENT_PLAN.md)。

## 1. 项目定位

Solaris Core 是面向应用嵌入的独立 C 网络内核，交付库、头文件、薄平台绑定、测试宿主与可复现构建。原生配置是 Surge 风格的 Solaris Conf `.conf`，其模型与行为由 Solaris 自身规范定义。

mihomo、Surge、sing-box、libclash 等可用于技术学习和独立对照；不承诺复制其配置、默认值、控制 API 或完整功能。原生格式迁移进度见 [开发计划](DEVELOPMENT_PLAN.md#21-原生配置迁移与近期优先级)。

自有运行时、配置编译、路由、DNS 和协议代码使用 C，发布数据面不依赖 Go runtime。已有 BoringSSL 依赖包含 C++；本项目不要求所有第三方依赖重新用纯 C 实现。

现有代码是可复用的实现素材。新目录、SDK、模块契约、配置模型和产物独立定义；不承担原 schema、ABI、结构体布局、函数表和宿主调用方式的兼容义务。HTTP 控制器、Web 面板、独立守护进程不属于当前交付目标。

## 2. Solaris 命名

| 对象 | 约定 |
| --- | --- |
| 自有函数 | `solaris_engine_create`、`solaris_config_compile_bytes` 等 `solaris_*` |
| 自有类型 | `solaris_engine_t`、`solaris_stream_t` 等 `solaris_*_t` |
| 宏、枚举常量和 guard | `SOLARIS_OK`、`SOLARIS_EAGAIN`、`SOLARIS_ENGINE_H` |
| 公开头文件 | `include/solaris/`，例如 `<solaris/engine.h>` |
| 构建标识 | `solaris_core`、`SOLARIS_ENABLE_TUN`；消费目标 `Solaris::core` |
| 原生库 | `libsolaris.so`、`libsolaris.a`、`solaris.dll`、`Solaris.xcframework` |
| 公共组件 | `solaris_tls_*` 等中立名称；协议名只用于对应 adapter/codec |

自有目录、include 路径、符号、配置标识、日志引擎标识、导出表、构建脚本、示例和测试统一清理。新工程不保留 `aproxy` 别名、兼容头文件、deprecated wrapper、旧 schema 转换器或 ABI 桥接。

第三方命名、协议标准名称和来源记录按原有规范保留；历史归档中出现旧名称不代表新接口接受它。

## 3. 分层

```mermaid
flowchart TD
    Host[宿主与平台薄绑定] --> API[Solaris C SDK]
    API --> Config[Solaris Conf 编译器与统一配置模型]
    Config --> Registry[静态模块注册与配置工厂]
    Registry --> Snapshot[不可变配置快照]
    API --> Control[模式 / 策略组 / Provider / 观测]
    Snapshot --> Control
    Snapshot --> Workers[多 I/O worker 运行时]
    Control --> Workers
    Inbound[入站] --> Flow[Flow dispatcher / UDP association]
    Flow --> Router[Router / DNS]
    Router --> Outbound[Outbound：协议节点或策略组]
    Outbound --> Services[Dialer / Transport / Session]
    Workers --> Flow
    Services --> Platform[Socket / TUN backend / 宿主回调]
```

原生配置解析与语义校验是独立的离线阶段；运行时只消费统一的 owned 类型模型与已准备资源。转发热路径不查询 `.conf`、YAML 或 JSON 文本树。
可选外部格式适配器位于核心模型之外，不能为第三方隐式行为向 engine/router/flow 增加特殊分支。

依赖规则：

- 公开 SDK 不暴露具体协议配置、libuv、BoringSSL 或 lwIP 类型。
- engine、router、flow relay、宿主 SDK 只依赖通用契约，不 include adapter 私有头文件。
- adapter 使用注入的服务和声明的共享 codec/transport；服务不反向依赖某个 adapter。
- 模块配置编译不创建 socket；实例构造不隐式联网，激活和懒连接由任务作用域管理。
- 网络 socket 的创建、protect、接口绑定与取消由统一服务执行，协议不能绕开平台策略。
- 具体平台 API 归 platform/backend，协议代码不直接调用 JNI、Network Extension、Wintun 或 UI。

## 4. 模块接口

| 契约 | 职责 |
| --- | --- |
| `stream` | 有序字节流、读暂停/恢复、写入、背压、半关闭、关闭屏障 |
| `datagram` | 完整消息与地址、零长度报文、多目的能力、有效长度限制、可选批量发送 |
| `outbound` | 查询有效能力，异步打开 stream/datagram，关闭实例 |
| `inbound` | 管理入口，向 dispatcher 交付连接/报文与 metadata |
| `inbound socket profile` | 可选的 TCP bind 前准备与逐包本地端点接收器；Linux TPROXY 用于接收原始目的端点 |
| `dialer` | 物理网络或经其他 outbound 拨号（代理链），统一 DNS、protect、网络绑定和 deadline |
| `transport` | 提供模块允许的 TCP/TLS/WS/gRPC/XHTTP 等载体 |
| `stream plugin` | 包装上游 stream factory，离线编译插件专属字段，不改变出站协议或原生 UDP |
| `session` | 管理多个子流共享的连接、keepalive、故障传播和退休 |
| `module descriptor` | 公开协议名与记录形态、离线配置编译与释放、宿主输入需求、实例工厂、依赖与能力声明 |

接口采用 opaque state、C 结构体和 const vtable 组合。规则、DNS upstream、provider 使用各自的窄接口，不加入一个覆盖所有业务的巨型 vtable。
DNS upstream 传输（udp/tcp/tls/https）与 outbound 一样以清单描述符登记并可单独裁剪（`src/contracts/dns/transport.h`）；域名规范化与 EXACT/SUFFIX/KEYWORD 匹配是路由与 DNS 共用的独立组件（`src/core/domain/`）。

`modules/builtin.json` 声明源码、依赖和可选能力；CMake 先按 `SOLARIS_ENABLE_*` 与 `prune_without` 的前置模块列表裁剪，再沿有效模块的 `requires` 拉入 `prune_without: true` 的内部组件，最后按清单顺序生成静态注册表。没有使用者的 codec、session、bridge 与 probe 不进入库；测试同样按实际构建能力登记。关闭 `SOLARIS_ENABLE_PROBE` 移除宿主显式 probe 的实现（SDK 可调用，返回 `SOLARIS_ENOTSUP`），不影响策略组探测。两种探测都关闭时才移除共享 HTTP probe。

### 引擎服务契约

`src/runtime/config/service.h` 定义 5 成员 `solaris_engine_service_t`：`name`、`prepare`、`commit`、`stop` 和 `release`。`engine_service` 清单条目生成静态表；配置事务只在已有阶段遍历启用的服务，不按模块名或构建宏派发。

- prepare 先在后台计算独立资源，再在控制 owner 上装入候选配置。DNS 首次启动可等待 DNS owner 的完成通知；收到 ACK 后才投递候选配置的各 I/O owner，不提前发布。
- commit 在发布围栏内重用同网络的健康测量，发布成功后切换 DNS 网络；健康调度器等退出围栏才激活新计划、取消旧计划。各服务保留自己的 owner、scope 与排空条件。release 在最后一个 bundle 引用仍受保护时断开弱引用，然后在围栏外释放资源。
- 健康服务另外提供 2 成员 `health_control` 能力：手动选择后的健康重算与 `check_now`。关闭 `SOLARIS_ENABLE_GROUP_HEALTH` 后，该服务及控制能力不注册；无需为策略编译、提交或停机保留替代实现。
- DNS 的离线配置与运行时入口各用窄描述符登记。`SOLARIS_ENABLE_DNS=OFF` 时整个 DNS 服务栈和 Fake-IP 一起移除；拨号仍可用系统 resolver，明确要求 DNS 服务或 strict DNS 的输入则拒绝。Fake-IP 候选池在 worker 0 准备、在发布围栏内移交，未发布的池在该 worker 排空时释放。

### 入站模块契约

`src/contracts/inbound/module.h` 定义 6 成员 `solaris_inbound_module_t`：`name`（`[Listener]` 类型词）、`transports`、`address`（是否需要地址/端口位置参数）、`compile`、`free_config` 和 `create`。
描述符通过 `modules/builtin.json` 的 `inbound_descriptors` 生成静态查找表；未知与被裁掉的类型同样返回 `SOLARIS_ENOTSUP`。
新增入站类型只需要自己的模块目录与清单条目，核心编译器、监听绑定和公开 SDK 不添加类型分支。SDK 公开类型名称字符串，仍由 ID/名称标识逻辑监听。

- 离线 `compile` 接收通用位置参数之外的带源位置字段、诊断接收器与预算。编译上下文只提供模块需要的只读跨段数据，例如认证 profile 和 DNS 客户端上游；模块验证支持的字段、缺省值与引用。image 持有不可变编译结果并通过 `free_config` 释放。
- 核心根据 `transports` 管理物理 TCP、UDP 或同端口 TCP+UDP 的 slot、owner、绑定覆盖、通配冲突、端口复用及失败回滚。`create` 在 owner 上接收窄 services（scope、路由、认证、观测与 resolver 等），不接收 manager，也不创建这些物理监听 socket。
- 实例 ops 仅处理已接纳 stream、datagram、`retire` 和 `close`。核心从当前 publication 捕获 admission lease（UDP 同时保活物理回复端点）；模块可保留 lease 供旧流排空。`retire` 禁止新接纳、保留已有工作，`close` 取消并排空，owner scope 是最终析构屏障。
- `transports = 0` 的入站（如 TUN）持有独立的 owner scope，不分配 socket slot。prepare 按 listener ID 注入宿主 packet attachment；模块从当前 publication 捕获不可变的 admission，和 socket 入站共用异步 route job。物理包源与配置代际分离，规则或控制视图变化不会替换相同的包源。DNS wire handler 接受两类入站的 TCP stream/UDP 请求，并使用其 admission 持有的 DNS binding 与 view。
- Linux TPROXY 用静态 socket profile 扩展通用 slot：TCP 在 bind 前设置透明选项，UDP 接收器在同一 owner 用 `uv_poll`/`recvmsg` 提供每包原始目的端点。profile 身份与有效传输组合参与 slot 复用判定；发布门控、默认 socket 路径和失败回滚不识别具体协议。
- 运行中物理监听或包源自行关闭时，slot 注册表的 `failed` 回调与 services 的 `closed` 回调只在 owner 上登记失败：按当前 publication 找到对应 binding，设置粘滞的失败状态和一个待通知标志，再投递 manager 唯一的事件节点；配置层自己请求的关闭（scope 已取消）不算失败。控制 owner 上的事件节点按 active 配置向宿主发出 `SOLARIS_EVENT_LISTENER`，健康服务改变选择时以同一节点发出合并后的 `SOLARIS_EVENT_SELECTION`。模块与 I/O 线程从不调用宿主。
- TUN 以 `tun_backend` 登记可选的 lwIP 和 system 工厂，编译与实例化共享同一张静态表。TUN 的 stack owner 持有真实栈与 packet I/O；flow owner 按 TCP 四元组或 UDP 源端点固定，双方只经有界队列传递 owned buffer 和 admission。TCP bridge 对每个方向预留读 credit，半关闭等待两侧 DATA/FIN 排空；UDP stack owner 编码回包，流侧在 ACK 前保留 association 与租约。scope 分属各自 owner，停机通过预留完成节点交换 ACK，不跨线程 retain/release scope。

### 嗅探模块契约

`src/contracts/policy/sniff.h` 定义静态 `sniff_descriptor`：传输、端口字段及缺省端口、返回“不匹配/需更多/得到域名”的无 I/O parser。`sniff_stage` 统一编译 TUN/TPROXY 监听参数与跳过列表，按注册表、传输和端口选择 parser，不依赖具体协议名。TCP 有界 prefix 在 flow owner 的路由前读取，最终原样转交；UDP 不等待后续数据报。QUIC parser 仅用公开 Initial 密钥处理首个数据报内已认证的 CRYPTO，不进入 TLS 会话或 QUIC 出站。Fake-IP/显式名称优先，原始目标、逻辑选路、嗅探名称和拨号目标分开保存。

### 代理链模块契约

每个出站协议经 `src/contracts/io/carrier.h` 的两个工厂取得底层：`solaris_stream_factory_t`（所有流，包括 TLS、代理网络与插件之下的那一层）和 `solaris_datagram_factory_t`（只用于真正发出数据报的协议：SS 原生 UDP 与 SOCKS5 UDP ASSOCIATE）。服务里的工厂为空时使用物理 socket；非空的数据报工厂还接受域名目的，此时协议不在本地解析服务器名。协议代码不知道自己是否在链上。

`proxy_chain` 模块（`SOLARIS_ENABLE_PROXY_CHAIN`）以两个单符号能力登记：`chain_config`（`src/config/image/chain.c`）在离线编译中解析 `underlying-proxy`、检查节点与组组成的引用图无环、校验各跳需要承载的流/域名/原生 UDP，并为 image 生成实例布局 `solaris_config_chain_t`：每个链式节点按下层可能经过的每条路径一个 slot，slot 记录承载它的 slot（`via`）和经过的节点，承载者总排在使用者之前。`chain_runtime`（`src/runtime/config/chain.c`）只做两件事：取 plan 时用调用方的控制视图沿下层组选出 slot，以及把 slot 的两个工厂绑定到承载 slot 的受保护 outbound。

worker 按布局逐 slot 创建实例：依赖 slot 在创建时对承载 slot 的实例取一个模块租约，在自己关闭时归还，因此承载实例总比依赖实例晚析构；承载 slot 退休后它的受保护 outbound 拒绝新打开（ECLOSED）。经承载 outbound 打开的通道复用 `solaris_outbound_stream_carrier/datagram_carrier`：它们只使用调用方拨号选项里的 `parent_scope`，在通道 on_close 前一直持有这道围栏（DNS 上游出口用同一对函数）。宿主 socket 策略只出现在第一跳的物理拨号里。plan 携带借用的 `hop_ids`，连接追踪把它复制进记录。没有链式节点的 image 不生成布局，worker 与此前一样每节点一个实例；裁掉模块时字段报 ENOTSUP，两个能力指针为 NULL，代码不链接。

### 流插件模块契约

`src/contracts/io/plugin.h` 定义 5 成员 `solaris_stream_plugin_module_t`：`name`、`requirements`、`compile`、`open`、`free_config`。
`modules/builtin.json` 的 `stream_plugin` 条目生成静态查找表；支持插件的出站按字段命名空间选择一个模块，插件独立编译自己的字段。未知或已裁剪的命名空间返回 ENOTSUP；通用编译器无插件类型分支。
`open` 在 owner 上以借用的不可变配置、信任对象和上游 carrier 发起连接，异步使用的数据由子流复制或持有。SS 在 TCP/UoT 的请求编码层与通用上游之间组合插件；原生 UDP 不变。

### TLS 安全模块契约

`tls_backend` 登记传输层的 5 个入口（信任对象创建、持有、释放，TLS stream 打开和 ALPN 查询）。`tls_roots`（可裁剪模块 `tls_system_roots`）登记操作系统信任库：能列出根证书的平台（Windows、Android、Linux）提供 `load`，创建信任对象时加入 BoringSSL 证书库；Apple 提供 `evaluate`，握手在 owner 事件循环的线程池上校验证书链。裁掉后只信任宿主 PEM。共享 probe、解析器和载体通过该能力实例化 TLS；关闭 TLS 后仅移除 TLS 路径，请求 TLS 时不会降级到明文。Shadowsocks 本身使用 crypto，可在无 TLS 的构建中保留。

`src/transport/tls/security.h` 声明 `solaris_tls_security_module_t`，`modules/builtin.json` 的 `tls_security` 条目生成字段到描述符的查找表。支持 TLS 的出站在共享 `proxy_transport` 中选择并离线编译一个安全模块；无模块匹配的未知字段返回 ENOTSUP。
安全模块提供自己的字段、编译和握手认证回调；每条连接在 owner 上创建并销毁握手状态。成功认证后仍使用原有 TLS stream，不加外层封装，不改变 Vision 的 raw 交接。普通 TLS 继续使用系统库与宿主 PEM 的信任及名称校验。

### 代理网络模块契约

`src/contracts/io/network.h` 定义 `solaris_proxy_network_module_t`：`network=` 的取值、自己的字段表、离线 `compile`，以及实例级 `create`/`open`/`retain`/`retire`/`release`。
`modules/builtin.json` 的 `proxy_network` 条目生成按名称查找的静态表（当前仅 XHTTP）。通用编译器只认 `network=tcp`（或空）与已登记的名称；名称保留在视图中交给出站，
出站在字段表中列出 `network` 才接受，否则在该字段报 ENOTSUP。共享 `proxy_transport` 一并校验并编译所选网络的字段，`create` 拿到不含网络的 TLS/REALITY 传输副本，
`solaris_proxy_transport_open` 改由网络实例返回字节流；协议适配层（VLESS、Trojan 及其 datagram 后端）无需 XHTTP 分支。实例由传输引用计数持有内存，由自己的 scope 持有 I/O，
出站退休时 `retire` 关闭空闲连接、拒绝新流，已有流自然排空。网络流不提供 raw 能力，Vision 的直通切换只发生在其上方的 VLESS encryption 层。

### 策略组模块契约

`src/contracts/policy/group.h` 定义 5 成员 `solaris_group_module_t`：`name`、`needs`、`compile`、`choose`、`free_config`。
`modules/builtin.json` 的 `group_descriptors` 生成静态查找表，`select`、`url-test`、`fallback`、`load-balance` 可分别裁剪。通用编译器只登记组名、解析节点/组引用并用迭代 DFS 拒绝环；配置 image 持有模块编译结果及子组优先的 DAG 顺序。模块负责字段、缺省值和校验，`choose` 是输入成员与状态、输出成员索引的纯函数，不访问 I/O 或可变全局状态。

- `MANUAL` 接受宿主手动选择；`HEALTH` 声明主动探测及其配置；`FLOW` 在接纳时选择，消费固定的 alive mask、原始目的/源地址和 owner 内递增序号。核心不按组类型名派发。
- engine 只有一个健康服务：控制 owner 持有 timer、每个活跃代际的探测表及发布权；worker 0 通过叶节点自己的 outbound 执行 HTTP(S) probe。prepare 建立预算内的 `(叶节点, URL)` 去重表，不发起探测；commit 后启用，reload 与 stop 取消旧任务。提交以宿主网络快照的 `network_revision` 判定失效：相同代际保留相同探测键的观测，不同代际发布 UNKNOWN 并立即重新探测。探测 scope、plan 和代际引用保活至关闭屏障完成。
- 健康快照与选择视图分开，均不可变；控制 owner 按 DAG 顺序重算，经同一个配置/控制视图 CAS 发布。健康或时延可以更新而不改变选择 revision；只有非 FLOW 成员或 FLOW alive 集合实际改变才推进它。手动选择与其影响的自动选择一起发布。
- 新 TCP 接纳/UDP association 固定配置和选择视图，沿 DAG 至多走组数个步骤解析到叶节点，持有对应 plan；存量流不重新选择。FLOW 没有全局选中节点，UDP 的 key 使用首个有效目的。节点健康、连接握手、选择原因独立报告。

### 路由规则模块契约与语义契约

路由规则采用 5 成员窄描述符 `solaris_rule_module_t`（`src/contracts/policy/rule.h`），通过 `modules/builtin.json` 的 `rule_descriptors` 静态注册并可单独裁剪：

```c
typedef struct solaris_rule_module {
    const char *name;              /* .conf 规则词：DOMAIN、IP-CIDR、RULE-SET…… */
    uint32_t needs;                /* DOMAIN / DST_IP / SRC_IP / PORT 需求位 */
    solaris_status_t (*compile)(const char *value, solaris_rule_builder_t *builder,
                                void **residual, const solaris_config_sink_t *diag);
    int (*match)(const void *residual, const solaris_rule_flow_t *flow);
    void (*free)(void *residual);
} solaris_rule_module_t;
```

- 核心拥有全部合并索引与编译期 builder，并在离线编译时一次性冻结为不可变 `solaris_route_table_t` 归配置 image 持有：
  - 一张开放寻址域名哈希表（负载 ≤ 0.75），同时承载精确与后缀键，查询做一次无分配的反向 FNV-1a 滚动哈希，在每个 label 边界探测后缀、位置 0 探测精确键；
  - 两棵扁平数组逐位前缀 trie（目的 IP / 源 IP），各自独立的 IPv4/IPv6 根；
  - 一条按规则序号升序排列的 residual 列表，扫描时在 `rule_index >= best` 处剪枝早停。
- 现有规则拆为 5 个独立可裁剪模块：`rule_domain`（`DOMAIN`、`DOMAIN-SUFFIX` 入域名表，`DOMAIN-KEYWORD` 入 residual，复用 `src/core/domain/`）、`rule_cidr`（`IP-CIDR`、`IP-CIDR6`、`SRC-IP-CIDR` 入前缀 trie）、`rule_port`（`SRC-PORT`、`DST-PORT` 入 residual）、`rule_network`（`NETWORK` 入 residual）和 `rule_set`（`RULE-SET`，展开宿主命名资源并复用各规则模块，不可索引行合并为单个“任一命中”residual）。`FINAL` 属于结构终止动作，留在配置编译器内。
- 配置编译器与 `src/policy/route/job.c` 不含任何按规则类型分支；新增规则类型只需增加自身目录并登记 `modules/builtin.json`。

**路由语义契约**（索引实现与线性参考实现必须逐项等价）：

1. **最早规则获胜**：全局结果等于各维度最早匹配规则序号的最小值；同键出现在多条规则时保留后续序号供 UDP 能力过滤回退，快速路径仍 O(1) 读取最早序号。
2. **规范化**：域名复用 `src/core/domain/` 的 ASCII 小写与去尾点规则（SUFFIX 另去一个前导点）；目的、源与解析结果地址在匹配前一律 unmap IPv4-mapped IPv6，使 `IP-CIDR`/`SRC-IP-CIDR` 的 IPv4 规则能匹配 `::ffff:a.b.c.d`。
3. **单次延迟 DNS 与 `no-resolve`**：`needs` 中的 `SOLARIS_RULE_NEED_DST_IP` 决定规则是否允许 `no-resolve`。当目标为域名且尚未解析时，仅在存在 `>= floor` 且严格早于当前 `best` 的无 `no-resolve` 目的 IP 规则（设为 `E`）时发起最多一次异步解析；解析使用首个可用数值地址，随后仅允许 `>= max(floor, E)` 的目的 IP 规则参与匹配，确保早于 `E` 的 `no-resolve` 规则不会事后命中。预先带有 `resolved_valid=1` 或数字目的地址直接从 `floor` 查询，不发起解析。
4. **UDP 能力过滤与 `FINAL`**：UDP 流量命中缺少 `SOLARIS_OUTBOUND_DATAGRAM` 能力的普通规则时，将 `floor` 推进到 `matched + 1` 继续求值；`FINAL` 为终止动作，缺少所需能力直接返回 `SOLARIS_ENOTSUP`。
5. **纯同步匹配与无 I/O 编译**：所有规则模块的 `compile` 与 `match` 均同步、无文件或网络 I/O；`RULE-SET` 仅读取宿主经 `solaris_config_options_t.resources` 传入的借用字节块。

内部接口轮廓如下，类型细节由 M0/M1 的实现任务确定；它不是已发布头文件：

```c
typedef struct solaris_outbound_ops {
    int (*capabilities)(void *state, const solaris_flow_meta_t *flow,
                        solaris_outbound_caps_t *out);
    int (*open_stream)(void *state, solaris_open_request_t *request);
    int (*open_datagram)(void *state, solaris_open_request_t *request);
    void (*begin_close)(void *state);
    void (*destroy)(void *state);
} solaris_outbound_ops_t;

typedef struct solaris_outbound_module {
    const char *name;              /* .conf 协议词：direct、reject、ss…… */
    const char *builtin;           /* 可选保留节点，如 DIRECT */
    int address, udp_default;      /* 记录是否带 server/port，udp-relay 缺省 */
    int (*compile)(const solaris_config_view_t *view,
                   const solaris_config_sink_t *sink,
                   solaris_budget_t *budget, void **out);
    uint32_t (*requirements)(const void *config);  /* 如需要宿主信任 */
    void (*free_config)(void *config);
    int (*create)(const void *config, const solaris_module_services_t *services,
                  void **state, solaris_outbound_t **out, solaris_error_t *error);
} solaris_outbound_module_t;
```

open request 携带只读 metadata、目标、固定的 dial plan、deadline、取消令牌、owner 和一次完成出口。UDP 额外携带 association 上下文，后续目的报文不重新打开整个协议实例。

services 注入 executor、timer、allocator/budget、resolver、dialer、transport factory、共享 TLS 信任与观测设施，不把整个 engine 指针暴露给模块。
dialer 的队列、超时与绑定是宿主/运行时策略，只经 services 注入，不是节点配置字段。

## 5. 注册、配置与能力

模块清单是源码、依赖、构建开关与 descriptor 的唯一枚举来源。显式静态注册、显式引用 descriptor，避免静态库裁剪丢失只靠 constructor 自注册的模块。
descriptor 的 `name` 就是 Solaris Conf `[Proxy]` 中的协议词，没有别名层；初始化时检查重名、非法名和依赖缺失，然后冻结 registry。
新增一个协议只改它自己的目录和 `modules/builtin.json`。

出站节点按下面的顺序编译，每个节点只编译一次，并在离线编译阶段完成：

1. 解析器只认语法：记录中不含 `=` 的前导项都是位置参数（`[Proxy]` 中依次命名为 server、port），不出现协议名。
2. 通用编译只做所有协议共有的部分：在生成的描述符数组里按 `type` 查找模块（未知协议与本构建裁掉的协议报同一条 ENOTSUP），
   按 descriptor 的 `address` 检查位置参数，处理 `name`、`type`、`udp-relay`（缺省取 `udp_default`）与 `network`；
   `builtin` 声明的保留节点（DIRECT、REJECT）用空 view 走同一路径。
3. 其余字段连同 server/port 以“带源位置的字符串 view”交给模块 `compile`。模块是字段名、默认值、范围和跨字段规则的唯一来源，
   通过诊断接收器报出任意多条错误，每条指向具体字段；通用层据此给出路径与行列号。消息是静态文本，不回显值或未知字段名。
4. image 用自己的 budget 持有每个节点编译好的模块配置及其需求位（如需要宿主信任），释放 image 时由模块 `free_config` 清零密钥。
5. prepare 不再编译节点：若有节点需要信任，就用系统库与宿主 PEM 创建一个不可变、可共享的 TLS 信任对象，经 `services->trust` 注入；
   各 owner 直接用 image 中的模块配置 `create`。模块配置可能被多次 prepare 共享，必须保持不可变。
   除缺少信任证书外，节点配置错误都在离线编译时带行列号报出。

跨模块引用解析为有代际生命周期的句柄，不在热路径查全局字符串表。

有效能力取实现、实例配置、所选成员和底层服务的交集，至少包含 TCP、UDP、域名目标、多目的数据报、本地映射复用范围、半关闭、批量发送和长度限制。查询无网络副作用，健康状态独立报告。

模块与库一起编译。内部 vtable 不构成动态插件 ABI；普通新增协议不增加宿主 API 函数或协议 enum，也不引入历史版本协商。
宿主通过 `solaris_build_get_module` 读取本构建的内容：CMake 从清单生成启用的可裁剪模块名，其余条目直接遍历同一组生成的静态注册表（出站、入站、代理网络、策略组、规则、DNS 传输、流插件）取其配置词，因此新增模块无需改动该接口。公开函数表 `solaris_api_t` 同样由清单的 `exports` 生成成员列表，库内静态断言与 `dlopen_sdk_contract` 保证表与导出一一对应；`SOLARIS_ABI_VERSION` 由头文件指纹检查强制随公开声明变化递增。

## 6. 需要保持的边界

- 策略组实现 outbound 数据面接口，另提供 group control 接口。选中节点、握手状态与健康状态分别表达。
- UDP 封装归 outbound：UoT/XUDP 使用共享 codec，TUN/SOCKS5 只依赖 datagram/association。
- TLS、WS、gRPC、XHTTP 可复用，组合必须由能力与配置声明允许；QUIC 使用适合 UDP/session 的后端，不强制经过 TCP 流水线。
- Vision 等特殊 raw 切换通过窄能力接口表达，并明确顺序；禁止强转其他模块的 `native()` 私有对象。
- 统计、测速、连接关闭和追踪通过通用包装层适用于所有 adapter，业务字节与传输字节在各自边界只计一次。
- 自动重试不得重放已交付给业务或不可重放的应用数据。

### 协议家族与组合

Shadowsocks 和 VLESS 分别在 `src/adapters/outbound/shadowsocks/`、`src/adapters/outbound/vless/` 内维护 descriptor、配置与协议私有实现。一个协议家族保持一个 registry 入口；加密、flow、UDP 封装属于实例配置和内部组合，不派生新的 outbound 类型，也不在通用层加入协议分支。

| 家族 | 内部职责 | UDP 方案 |
| --- | --- | --- |
| VLESS | 基础请求/响应、VLESS encryption、`xtls-rprx-vision` 分开实现；encryption、flow、底层载体分别校验 | XUDP；由 VLESS 模块建立承载并接入共享 framing，不以 UoT 替代 |
| Shadowsocks | 配置/密钥、AEAD TCP、原生 UDP packet codec 与 socket 生命周期分开 | 原生 UDP 或显式选择 UoT；UoT 经过 SS 的加密 stream |
| AnyTLS | 协议握手/帧与 session 调度分开 | 通过 session 子流接入共享 UoT |
| Trojan | `src/adapters/outbound/trojan/` 内编译凭据并实现请求、分帧；复用共享出站 TLS | Trojan 帧保留在协议模块；共享流式 datagram 后端管理队列、背压与关闭 |
| NaiveProxy | `src/adapters/outbound/naive/` 实现 CONNECT 头、认证和 padding codec；组合共享出站 TLS、HTTP/2 client、session pool 与 record filter | 经 CONNECT 子流接入共享 UoT v2，不拨号到 UoT 特殊目标 |
| XHTTP（代理网络） | `src/transport/xhttp/` 的 config/request/pool/stream：字段编译、请求头与填充、XMUX 连接池（HTTP/2 client）、三种模式的单条字节流 | 不改变上层封装：VLESS 仍用 XUDP、Trojan 仍用自身 UDP 帧 |
| WS / HTTP Upgrade（代理网络） | `src/transport/upgrade/`：`client.c` 是两者共用的 HTTP/1.1 Upgrade 握手（字段编译、Chrome 请求、101 校验，`http1_upgrade` 辅助模块），`ws.c`/`httpupgrade.c` 各为一个 record filter codec（帧或直通）；连接经共享 stream filter 的 control 写入与本地半关闭钩子 | 同上 |
| gRPC（代理网络） | `src/transport/grpc/`：字段与路径编译、gun 消息 codec（stream filter）、HTTP/2 连接池（每条流一个 POST） | 同上 |

裸 VLESS 指没有 VLESS encryption、没有 Vision flow 的基础协议，可使用已声明的 plain/TLS carrier。VLESS encryption 是协议自身的加密层，Vision 是 flow 行为，两者不能用普通 TLS 的实现代替；允许的组合分别声明和验证。Vision 所需的 raw 切换由中立 transport 的窄能力接口提供，禁止访问 TLS 后端私有结构。协议依据见 [Project X 的 encryption/flow 定义](https://xtls.github.io/config/outbounds/vless.html)。

UoT/XUDP 的线格式 codec 与有界流式 datagram 生命周期放在共享层；adapter 负责选择封装、协议请求和承载。UoT 不能放入 AnyTLS 私有目录后供 Shadowsocks 反向引用。SS 的原生 UDP 与 UoT 共用 datagram 契约，但分别拥有对应封装、背压和错误路径；失败不静默切换方案。参考 [VLESS XUDP 配置](https://sing-box.sagernet.org/configuration/outbound/vless/)、[SS UoT 配置](https://sing-box.sagernet.org/configuration/outbound/shadowsocks/) 与 [UoT 线格式](https://sing-box.sagernet.org/configuration/shared/udp-over-tcp/)。

共享 `http2` 模块（`src/transport/http2/`、`SOLARIS_ENABLE_HTTP2`）拥有私有 nghttp2 依赖。其 owner 内 client 接口在任意流载体上建立 prior-knowledge HTTP/2（包括明文 h2c），接受调用方头字段，管理请求体、响应头/响应体、双级流控、RST/GOAWAY 与关闭排空。TLS、ALPN 和代理语义均由调用方决定；Chrome 模板可独立选择。Naive、XHTTP 与 gRPC 已接入（XHTTP 另用每连接头块上限与 PING 保活选项，gRPC 可开 PING 保活，均缺省关闭）；完整响应后的 `RST_STREAM(NO_ERROR)` 按 RFC 9113 §8.1 结束请求而非报错。DoH 目前仅共享依赖并保留自身 session 实现。关闭 HTTP/2 会裁掉依赖它的模块，无消费者时亦不构建、不链接 nghttp2。

这些是目标边界；未实现组合不发布能力、不接受后忽略配置。实际支持项见 [兼容矩阵](COMPATIBILITY.md)，M1 的逐项验收见 [开发计划](DEVELOPMENT_PLAN.md)。

## 7. 目录与对象生命周期

```text
include/solaris/                    公开 C SDK
src/api/engine/                     engine SDK facade
src/api/common/                     错误与版本 API
src/core/io/                        地址、通道与 outbound 通用操作
src/core/module/                    registry、配置与实例编排
src/contracts/{io,module,runtime,flow}/  按职责归组的内部契约
src/runtime/engine/                 控制线程、generation 与启停屏障
src/runtime/executor/               I/O worker、mailbox、scope 与 deadline
src/runtime/memory/                 buffer 与预算
src/runtime/security/               跨 worker 重放状态
src/runtime/services/               分配、时钟与失败注入服务
src/config/conf/                    原生 lexer/parser 与源位置 AST
src/config/image/                   owned 配置模型、语义校验与编译入口
src/config/view/                    类型化配置视图与诊断
src/config/outbound/                dialer/proxy 共用配置
src/policy/route/                   合并路由索引、builder 与通用异步 route job
src/policy/rule/{domain,cidr,port,network,ruleset}/  独立可裁剪路由规则模块
src/policy/group/                   策略组描述符、配置与纯选择器
src/runtime/config/health.c         engine 健康调度、不可变结果与控制视图发布
src/flow/udp/                       association、mapping、reply endpoint
src/dns/system/                     异步系统 resolver
src/codec/address/                  共享地址线格式
src/adapters/outbound/{block,direct,shadowsocks,vless,anytls,trojan,naive}/  协议家族模块
src/transport/socket/               物理 socket、TCP/UDP 与平台策略
src/transport/stream/               carrier 组合与 record filter
src/transport/tls/                  TLS 通道与信任上下文
src/transport/http2/                共享 HTTP/2 client 与可选 Chrome 模板
src/transport/session/              共享 session、子流与空闲复用
src/transport/datagram/             流式 datagram 生命周期与 UoT 组合
src/codec/uot/                      UoT v2 独立报文编解码
modules/                           模块与构建清单
tests/contracts/{runtime,module,io,transport,flow,outbound}/  组件契约
tests/support/{runtime,io,transport,flow,outbound}/           测试支持与独立对端
tests/{sdk,consumer}/               SDK smoke 与安装消费
scripts/verify/                    符号、模块与安装产物检查
cmake/                             构建入口、依赖与包配置
```

目录按可组合的职责组织，同一组件的实现、私有头文件与后端适配就近放置。新增代码先归入所属组件；出现独立职责或可复用组合时再抽子目录，避免持续向层根目录堆放文件，也不按文件扩展名单独建立 `headers/`、`sources/`。公开 SDK 保持一个稳定的 `solaris/` include 命名空间。

组件之间通过契约或明确的共享服务引用，目录调整不改变依赖方向。codec 归 `src/codec/<用途>/`，socket/TLS/session 等通道后端归 `src/transport/<组件>/`，协议私有组合归 `src/adapters/<方向>/<家族>/`。测试与独立对端按对应组件归组，共用测试工具放在相应 support 目录。移动文件时同步模块清单、CMake、include、脚本路径与当前文档链接。

当前 SS 已分为 `module.c`、`crypto.c`、`stream.c`、`packet.c`、`native_udp.c` 和私有头文件；VLESS 已分为 `module.c`、`stream.c` 和私有头文件；AnyTLS 的模块、session codec 与 padding 分离，通用 session 生命周期位于共享 transport 目录。后续 VLESS encryption、Vision、XUDP 接入代码归其家族目录，UoT/XUDP 的可复用 codec/stream backend 归共享层。原生 Conf parser、router、provider、DNS cache/Fake-IP 与 platform/TUN 在对应阶段按同一规则扩展，未交付组件不创建空实现占位。

配置属于 snapshot，模块实例属于 worker/runtime generation，session 属于模块实例，flow/association 持有本次选定的引用。关闭先停止新任务并排空异步完成，引用归零后才 destroy；配置提交不释放仍被旧连接使用的对象。

并行与 I/O 所有权详见 [运行时](RUNTIME.md)，UDP 语义详见 [UDP/NAT](UDP_NAT.md)，宿主边界详见 [配置与 SDK](CONFIGURATION_AND_SDK.md)。

## 8. 框架成立的标准

基础 adapter 就绪后，再增加 SOCKS5 outbound；允许改动协议模块、注册/构建清单、测试和文档，engine/router/TUN/公共 SDK 不增加协议逻辑。新节点应自动参与策略选择、测速、统计、连接关闭和统一生命周期测试。

全新 L3、内核卸载等语义确实超出现有契约时，可评审并扩展窄接口，同时补公共测试；不通过通用模块中的协议特判绕过边界。

参考 mihomo 的 [adapter 契约](https://github.com/Herta-Network/mihomo/blob/9f121787bb563fe655d2789cbf6dbcc7ae19a0c9/constant/adapters.go) 与 [公共 adapter 实现](https://github.com/Herta-Network/mihomo/blob/9f121787bb563fe655d2789cbf6dbcc7ae19a0c9/adapter/outbound/base.go)。调查过程见 [历史归档](../archive/2026-11-03/FRAMEWORK_ARCHITECTURE.md)。

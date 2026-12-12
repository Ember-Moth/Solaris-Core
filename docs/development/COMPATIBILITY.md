# 能力、协议与平台支持矩阵

Solaris Core 按独立内核推进，当前配置入口为 Solaris Conf v1 `.conf`。字段与语义见[原生规范](CONFIGURATION_AND_SDK.md)。
协议/平台能力按实际验证声明；历史 YAML/mihomo 差分不构成当前格式兼容承诺。

| 能力 | 当前状态 | 任务/验收 |
| --- | --- | --- |
| Solaris C 生命周期、操作事件、状态 info、flush/destroy | 已实现；macOS arm64 本机验证 | M0-03 / G-LIFE |
| 运行时事件与监听状态 | `on_event` 按 `kind` 区分操作完成、监听/包源自行失败（LISTENER）和策略组选择（SELECTION：每次 commit/apply 后各组一次 CONFIG 快照，之后健康检查的 HEALTH 变化，均带当前 `selected_id`）；只在控制 owner 投递并按监听合并，控制快照报告监听 ACTIVE/FAILED 与失败状态。包源失败经公开 SDK（FD 设备对端关闭）、选择快照与变化经公开 SDK 和健康服务契约验证；socket 监听失败路径无可控注入，仅代码覆盖 | `runtime_events_sdk_contract` / `group_health_contract` / `runtime_control_contract` / `group_acceptance_contract` |
| 一次调用应用配置 | `solaris_engine_apply_config` 以单一操作完成 prepare + commit，可取消；两步接口保留 | `runtime_events_sdk_contract` / 配置宿主样例 |
| ABI 版本与函数表 | `SOLARIS_ABI_VERSION`/`solaris_abi_version` 精确匹配，公开头文件指纹强制递增；`solaris_get_api` 返回由导出清单生成的全部函数表，供 dlopen 宿主单次 dlsym 使用。macOS 共享库经 dlopen 逐项核对；Windows LoadLibrary 未验证 | `dlopen_sdk_contract` / `abi_version_contract` |
| 构建内容与日志文本 | `solaris_build_get_module` 列出启用的可裁剪模块及各注册表的配置词；`solaris_log_level_string/event_string` 返回静态文本 | `runtime_events_sdk_contract` |
| 共享/静态安装包与 `Solaris::core` | 已实现；macOS arm64 全模块共享/静态独立 C/C++ 与纯 C 消费，x86_64 基础共享包经 Rosetta 运行 | M0-04 / G-BUILD |
| 多个 engine 内 I/O workers | 已实现 1–32 配置，双 worker 本机验证 | M1-01 / G-WORKER |
| stream/datagram、buffer/scope、Direct/Block | 内部接口已实现，双栈受控对端验证 | M1-02/M1-04 / G-LIFE |
| 模块 registry/配置工厂 | 内部接口已实现；离线 `.conf` 编译时由各模块 compile 一次性生成节点配置并带行列号诊断，image 持有配置；prepare 只创建一个共享 TLS 信任对象并按 image 配置建实例；双 worker 配置/plan 交接、每 worker 运行时 bundle、失败整批回收与延后退休已接入 | M1-03 / M2-03 |
| 单 datagram 多目的复用、空包/真实 source | Direct socket 路径已验证 | M1-02/M1-04 / G-UDP 子项 |
| UDP association、目的映射/reply endpoint 服务 | 已实现；命名空间隔离、固定 worker/plan、双栈/域名、deadline/关闭本机验证；映射模式可查询 | M1-05 / G-UDP 基础子集 |
| DNAT/Fake-IP 回复恢复 | `.conf` → SDK 验证每映射租约及 Direct 隔离；SS 原生 UDP/UoT、VLESS XUDP、AnyTLS UoT、SOCKS5 各用独立对端验证同端点隔离、回复地址族与端口恢复、资源耗尽 | M3-F01–F03 / G-UDP；不外推至公网 NAT 与设备 |
| Fake-IP 检查点 | C SDK 导入与导出、候选回滚、同 engine 重启保留与冷启动恢复；持久化由宿主负责，或设置 `fakeip_checkpoint_path` 由 engine 尽力保存到文件 | M3-F04 / `fakeip_checkpoint_sdk_contract`、`fakeip_persist_sdk_contract` |
| 中立 TLS、裸 VLESS TCP/plain 或 TLS | 内部配置工厂已接入；固定 sing-box v1.12.12 双 worker/双栈/域名互通；显式 CA 与 identity 校验；encryption/flow 组合分别见下表，`.conf` → SDK 的 plain/TLS 与 XUDP 基线已验证 | M1-06a/b / G-INTEROP 子项 |
| VLESS encryption | 已接入 `mlkem768x25519plus`，native/xorpub/random、1-RTT/0-RTT、X25519/ML-KEM 密钥及 relay 链；固定 Xray 的 TCP/XUDP/association 与独立 crypto fixture 本机通过 | M1-06c / G-INTEROP |
| VLESS `xtls-rprx-vision` | 已接入 padding、内层 TLS 1.3 识别和双向 raw 切换；固定 Xray 的 TLS 1.3、三种 encryption 外观及 encryption-over-TLS 组合通过；基础 flow 拒绝 UDP 443，后缀 `-udp443` 放行 | M1-06d / G-INTEROP |
| VLESS XUDP | Single XUDP 已接入 plain/TLS、共享 datagram backend 与 association；固定 sing-box/Xray 和独立线格式对端已验证；已实现稳定 GlobalID 的跨连接恢复，固定 Xray 验证 UDP 映射连续；不重放数据报 | M1-06e / G-UDP U06/G-INTEROP |
| SS AEAD/2022 TCP/native UDP | 三种 AEAD、两种 2022 AES 与 2022 ChaCha 已接入；AES EIH/多用户最多 8 层身份链，独立对端验证 | M1-06f / G-INTEROP 子项 |
| SS UoT | 原生 `udp-over-tcp=true` 使用共享 UoT v2，并要求显式 `udp-over-tcp-version=2`；六种 cipher 的内部和 `.conf` → SDK 路径已互通，无 v1/connect 模式 | M1-06g / M2-01 / G-UDP U06 |
| AnyTLS/session/UoT | AnyTLS v1/v2 协商、TLS、padding 更新、session 空闲策略与共享 UoT 已接入；本机双 worker/双栈/域名互通；协议无半关闭 | M1-06g/h / G-INTEROP |
| Trojan TCP/UDP | 使用共享出站 TLS；TCP 支持域名与半关闭，Trojan UDP 帧在 TLS 流上传输，支持多目的、IPv4/IPv6/域名。固定 sing-box v1.12.12 经 `.conf` → SDK 验证双 worker TCP、UDP 及错误密码/证书名称失败。`SOLARIS_ENABLE_TROJAN=OFF` 或 TLS 关闭时裁掉 | M5-01 / G-MODULE/G-INTEROP |
| NaiveProxy HTTP/2 CONNECT / UoT v2 | 共享 Chrome TLS、HTTP/2 多路复用、Basic、padding 探测及探测后的 fast open。固定的未修改 sing-box v1.12.12 验证并发双向 TCP、认证拒绝和多目的双向 UoT（IPv4/IPv6/域名）；UDP 回程按该版本实际上线的无 padding 字节变体解码。不含 HTTP/3/QUIC，未验证真实 NaiveProxy/Caddy | M5-04 / G-MODULE/G-INTEROP，[线格式与版本限制](TLS_BACKEND.md#naive-http2-connect) |
| SOCKS5 outbound 扩展试验 | 已实现 CONNECT/UDP ASSOCIATE、无认证或用户名密码、双栈/domain、控制连接生命周期、select/测速/观测；无 BIND、UDP 分片或 TLS 配置入口 | M1-08 / G-MODULE/G-INTEROP |
| Solaris Conf `.conf` | 已接原生 lexer/AST、严格字段编译、C SDK、样例、配置发布与安装宿主；字节/文件入口唯一格式 | CFG-01–04 / 原生 G-CONFIG |
| 旧 mihomo YAML 入口 | 已移除；历史参考工具独立归档，不在默认构建/CI/安装中 | [历史证据](../../tests/archive/yaml/README.md) |
| 模块化索引路由与异步 route job | 已实现 5 成员规则模块契约（`rule_domain`/`rule_cidr`/`rule_port`/`rule_network`/`rule_set`，均可单独裁剪）、合并开放寻址域名表 + 目的/源前缀 trie + 剪枝 residual 列表、`RULE-SET` 宿主命名编译资源、rule/global/direct（global 模式私有与特殊目的地缺省直连，Fake-IP 按恢复后的域名判断）、一次惰性 DNS、UDP 能力过滤、固定 plan、取消/超时/stop；已接入 TCP/UDP 入站并经差分与端到端代理流量验证 | M2-02a–e / CFG-06 |
| 入站模块登记与裁剪 | `[Listener]` 类型名直接查找静态模块；`SOLARIS_ENABLE_PROXY_INBOUND` 裁剪 http/socks5/mixed，`SOLARIS_ENABLE_DNS_LISTENER` 独立裁剪 dns（保留内部 resolver）。旧快捷监听字段不接受；SDK 快照报告类型名而非枚举 | CFG-07 |
| SOCKS5/HTTP/mixed 内部入站 | TCP、UDP ASSOCIATE、认证、多监听器、WebSocket Upgrade/CONNECT WS/WSS 和回环互通已实现；普通 HTTP 每连接单请求；已有 `.conf`/公开 SDK 激活与更新入口；[用法与限制](PROXY_INBOUND.md) | M2-04 内部路径已实现 / G-LIFE/G-UDP |
| 配置与控制 SDK | 离线编译、prepare/commit、模式/节点选择、owned 节点组/连接快照、连接关闭、流量、可取消测速与有界日志已公开；取消、乱序完成与回调屏障已实现 | M2-05a–d 已接通 |
| prepare/commit/retire 配置事务 | 运行时 bundle、全局 revision CAS、物理监听复用/端口交换、失败回滚及旧连接/UDP lane 保活已接通；显式 stop 清空并排空全部代际 | M2-06 主配置/监听路径；完整配置差分与 M2-07 证据见开发计划 |
| 最小系统域名解析 | TCP 与 UDP association 使用 getaddrinfo；底层 Direct UDP send 仍只接收数值地址 | M1-04/M1-05 |
| DNS policy/DoH/DoT/Fake-IP | DNS/hosts/cache、UDP/TCP 服务、原生域名策略、多上游并发查询（首个答复胜出，SERVFAIL 等失败答复不抢先）、经节点/组的 TCP 上游出口、未写角色不继承经代理上游的安全缺省与静态/运行时依赖环检查已接入并经 `.conf` → SDK 验证；Fake-IP 答复与代理入站恢复已接入；`tls://` DoT 与 `https://` DoH（仅 HTTP/2）连接池已接入；DoH HTTP/1.1 未完成 | M3-01–M3-03 / G-UDP |
| 双栈 TUN 入站 | `[Listener]` 的 `tun` 类型和 C SDK 的 FD/packet I/O，lwIP/system、跨 owner TCP/UDP bridge、异步路由、UDP/TCP DNS 劫持及 Fake-IP 恢复；Apple 提供 NetworkExtension utun FD 查找；native/Wintun 为内部接口。[限制与用法](TUN.md) | M3-T01/T02/T03/C01，实际 Extension/驱动待验收 |
| Linux TPROXY 入站 | `tproxy` 数字地址监听，双栈 TCP/UDP、Fake-IP 与共用嗅探；宿主配置防火墙、策略路由和 socket mark。`SOLARIS_ENABLE_TPROXY=OFF` 裁剪；非 Linux 编译监听返回 ENOTSUP。[用法](CONFIGURATION_AND_SDK.md#linux-tproxy) | G-MODULE/G-DEVICE，真实转发由 Linux root opt-in 验收 |
| TUN 嗅探 | HTTP/1 Host、TLS SNI、QUIC v1/v2 client Initial；Fake-IP 优先，UDP 只看首包，不解析 ECH 内层 SNI | M3-T04，公开 SDK 合成包测试与 RFC 向量 |
| 平台接入（系统 VPN 服务、语言绑定、打包） | 由宿主实现，不属于本项目交付；内核提供 C SDK 的 FD/packet I/O、socket 策略回调与 Apple utun FD 查找，真机验收由宿主进行 | M3-05（内核侧） |
| Provider、Geo/进程/逻辑规则、持久化 | 尚未实现（`RULE-SET` 宿主命名资源已随 CFG-06 交付，不含自动下载/Geo `.dat`/逻辑组合） | M4 / G-CONFIG/G-RELOAD |
| 代理链（`underlying-proxy`） | 可裁剪的 `proxy_chain` 模块：远程节点经节点或策略组拨号自己的服务器，任意深度至 8 个节点；编译时拒绝节点/组引用环、无意义的目标与不能承载所需 TCP/原生 UDP 的下层。服务器名交给上一跳、不在本地解析，宿主 socket 策略只作用于第一跳；每条路径一个出站实例，组选择在取 plan 时固定，连接记录给出实际经过的下层节点。固定 sing-box v1.12.12 与 Xray v26.10.31 经 `.conf` → SDK 验证 SS → VLESS（XUDP）、SOCKS5 → Trojan（Trojan UDP）、SOCKS5 → SS UoT、SS → AnyTLS UoT、SOCKS5 → SS 原生 UDP、SS → SOCKS5 原生 UDP、SOCKS5 → SS → Trojan 三跳、组下层切换、中间跳失败、测速与 url-test 健康经整条链、取消与重载；严格 DNS 下无本地查询、首跳外无受保护 socket | M6-02 / G-CONFIG/G-INTEROP；`config_chain_contract`、`chain_runtime_contract`、`runtime_chain_contract` |
| 策略组与主动健康检查 | 原生 `select`、`url-test`、`fallback`、`load-balance` 独立模块；DAG 嵌套、时延滞回、故障切换、rendezvous hashing/源地址粘滞/每 worker 轮转；单一去重健康服务与公开 `check_now`（组的每个成员一条当前路径）、网络失效、健康/选择快照；`GLOBAL` 依次包含全部组、节点与 DIRECT/REJECT 并初选第一个成员（`config_global_mode_contract`）。已接纳 TCP/UDP plan 固定；不提供被动失败判定、TTL 粘滞表或选择持久化 | M4-02 / G-CONFIG/G-RELOAD/G-INTEROP |
| 连接追踪与流量 | 接纳/握手/待路由/flow/association 记录、有界历史、公开按 ID/当前集合关闭并等待排空；USER/PROBE 逻辑分桶与独立物理 socket 汇总 | M1-07 / M2-05c / G-LIFE |
| HTTP(S) 单次测速 | 公开节点/组目标的 HEAD 请求，完整响应头与写入完成才成功；组目标沿嵌套选择解析到当前叶节点并经过其代理链；复制输入、HTTPS 信任（系统库与宿主 PEM）与身份验证、整体 deadline、取消与完整回收 | M1-07 / M2-05d / G-INTEROP；`config_global_mode_contract` |
| XHTTP / XMUX（`network=xhttp`） | 可裁剪的代理网络模块，对齐固定 Xray v26.10.31：packet-up/stream-up/stream-one（仅 HTTP/2，TLS 或 REALITY），XMUX 选择、轮换与保活，填充/混淆/会话与序号位置/上传数据位置/限流全部客户端字段。固定 Xray 经 `.conf` → SDK 验证 VLESS（plain、encryption、Vision+encryption 直通、XUDP）与 Trojan（含 UDP）在 TLS/REALITY 上的 17 组组合、各混淆位置、XMUX 连接计数、404/取消/关闭/重载；独立 Go net/http 对端验证 seq、间隔、批量、乱序完成与非 200 路径。Vision 无 encryption 与 Xray 一致不可用。无 HTTP/1.1、HTTP/3、downloadSettings 与入站 | M5-02 / G-INTEROP 子项 |
| WS / HTTP Upgrade / gRPC（`network=ws`、`httpupgrade`、`grpc`） | 三个可分别裁剪的代理网络模块，对齐固定 Xray v26.10.31：WS 与 HTTP Upgrade 共用 Chrome 159 WebSocket 开场握手（ALPN 只提供 `http/1.1`），WS 为 RFC 6455 客户端帧（随机掩码、ping/close 应答，不实现压缩扩展），HTTP Upgrade 升级后为原始流；gRPC 为 gun（Hunk/MultiHunk）格式，HTTP/2 用 Chrome 159 模板并按实例复用连接。固定 Xray 经 `.conf` → SDK 验证 VLESS 与 Trojan 在三种网络上的 TCP/UDP（TLS、明文；gRPC 另含 REALITY 与 multiMode/自定义路径）、Vision+encryption 直通（ws、gRPC）、服务端心跳 ping、错误路径/服务拒绝；另有原始对端在线路上核对 ALPN 与握手字段顺序。Vision 无 encryption 与 Xray 一致不可用；ws/httpupgrade 不支持 REALITY（同 Xray），不发送早期数据（`ed`），不接受 heartbeatPeriod | M5-02 / G-INTEROP 子项 |
| SS + ShadowTLS v3 | 已接入可裁剪的流插件；严格 TLS 1.3、宿主信任与证书身份校验。固定 sing-box v1.12.12 通过 `.conf` → SDK 验证 SS AEAD/2022 TCP、UoT v2、原生 UDP 旁路及失败无 SS 数据；无旧版本与非严格模式 | M5-02 / G-INTEROP 子项 |
| REALITY | 已接入可独立裁剪的共享出站 TLS 安全模块；固定 Xray 验证 VLESS 与 Vision（仅 hybrid share、hybrid 加 X25519）及 XUDP；固定 sing-box v1.12.12 验证 AnyTLS TCP/UoT。错误公钥、short ID、过期时间及伪装站点证书均拒绝，且不发送代理数据；不支持 spider 及附加 ML-DSA 验证 | M5-02 / G-INTEROP 子项 |
| 系统信任库 | 可裁剪模块 `tls_system_roots`：普通 TLS、HTTPS 检查/测速与加密 DNS 默认信任系统根证书，宿主 PEM 追加其上（最多 4 MiB），`SOLARIS_TRUST_PEM_ONLY` 只用 PEM。Apple 经 Security.framework 在线程池逐链评估（含用户/MDM 根）；Android（Conscrypt APEX，否则系统目录）、Linux（捆绑文件/目录与 `SSL_CERT_FILE`/`SSL_CERT_DIR`）与 Windows（CryptoAPI `ROOT`，服务器认证用途）每进程读取一次进 BoringSSL 证书库。契约覆盖 ubuntu/Windows 系统库非空、macOS 系统锚点非空与 Security.framework 拒绝临时 CA，以及临时 CA 经 PEM 追加、只用 PEM、超过 256 KiB 的 PEM 握手成功与只用系统库被拒；裁剪构建另有一组 CI 组合。尚待 CI 首次运行确认；Android/iOS 仅交叉编译与链接，未在设备上运行；系统库成功路径未用公网证书验证 | `tls_system_roots_contract` / `module-pruning` |
| 出站 TLS ClientHello 指纹 | 固定 [Chrome 159.0.8154.59](TLS_BACKEND.md#固定的出站-clienthello) 首次与 TLS 1.3 恢复基线；信任锚 ID 不改变证书校验。普通 TLS（含 DoT/DoH）可恢复，无 0-RTT；REALITY/ShadowTLS v3 不恢复。保留协议 ALPN、DoH 套件及认证与版本限制；无配置选项，不涉及 HTTP/2 指纹或流量形态 | `tls_client_hello_contract` / G-INTEROP |
| Restls/JLS/实际 ECH 等额外组合 | 生产出站/配置尚未接入；[TLS 库补丁](TLS_BACKEND.md) 的 Restls/JLS 认证握手经独立对端验证 | M2-03/M5-02 / G-INTEROP |
| Windows/Linux/OpenHarmony | M0 Windows/Linux CI 已通过；本批 Windows MinGW 32/64 位基础库与 C 宿主交叉链接通过，x64 DLL 当时仅导出 56 个公开 API（当前清单为 79 个，以 `modules/builtin.json` 的 `exports` 为准，未在 Windows 复验）；本批无 Windows/Linux 原生运行或远端 CI | M0-05/M5-03 / G-BUILD/G-DEVICE |
| QUIC/Hysteria2/TUIC/DoQ/HTTP3 | 尚未实现 | M6-01 / G-INTEROP |
| DNS-over-TLS / DNS-over-HTTPS（h2） | 已接入原生 `tls://`、`https://` 上游；独立 Python TLS 与 Go HTTP/2 对端、`.conf` → SDK → 代理流量与安装宿主验证；nghttp2 1.71.0 私有静态依赖，`udp`/`tcp`/`tls`/`https` 各为独立 DNS 传输模块，可分别裁剪（`SOLARIS_ENABLE_DNS_UDP/TCP/DOT/DOH`） | M3-02 / M3-D05 |
| 多核吞吐、尾延迟、能耗改善 | 未测量 | M6-03–M6-04 / G-PERF |

当前实现不接受旧项目的原 schema，也不提供 mihomo HTTP 控制器。原协议代码/探针保存在 Git 历史和文档归档中，其通过记录不计为新实现的支持状态。

## 原生配置边界

支持 General、Proxy、Proxy Group、Rule、Listener、Authentication、DNS、DNS Policy、Host；字段、单位、默认值和限额在[原生规范](CONFIGURATION_AND_SDK.md)统一维护。
原生样本覆盖词法/凭据保真、完整消费、未知字段、源位置、内存预算、逐点分配失败、所有权与并发编译。
`config_native_contract` 独立声明 owned 模型和真实 route job 的预期，覆盖 10 类规则、延迟 DNS、UDP 能力过滤与显式 FINAL。
FINAL 所选节点缺少所需能力时拒绝，不回退 Direct；没有 Rule 的 direct/global 配置不能通过控制或模式继承进入 rule。

M2 的 176 个完整加载器差分样本和 20 个 YAML 解码样本保存在 [历史测试目录](../../tests/archive/yaml/README.md)。
它们仅描述历史版本，不再用来约束 Solaris 默认值；旧 parser/libyaml 不编入 SDK，也没有长期双格式入口。

## 运行时与重载的已验证范围

公开 `runtime_proxy_contract` 及搬迁安装宿主覆盖 HTTP/CONNECT/WebSocket、SOCKS5 TCP/UDP、双 worker、
候选未开放业务、绑定失败、stale CAS、端口交换、旧 TCP/UDP 新地址族保活、认证/禁 UDP/移除、规则惰性 DNS 和 stop/restart。
`runtime_protocol_contract` 使用固定 sing-box v1.12.12，从 `.conf` 经公开 SDK 和真实入站验证 16 组配置：
六种 SS cipher 的 native UDP/UoT v2、VLESS plain/TLS + XUDP、AnyTLS、SOCKS5；每组覆盖两个 worker 的 TCP、IPv4/IPv6 UDP、公开 HTTP/HTTPS 测速和旧连接退休。
`runtime_control_contract` 验证接纳时固定控制视图、提交时迁移选择、握手/UDP 控制连接关闭、关闭后新流、准确逻辑计数、
测速取消/超时/跨提交/stop，以及日志 cursor/覆盖和销毁后的 owned 快照。物理流量只汇总 socket payload，
共享 session 无法准确拆分 USER/PROBE，物理值不可与逻辑值相加。
`runtime_advanced_contract` 补充 30 组 VLESS encryption/Vision/TLS/UDP443 和 16 组 SS AES EIH（1/2/8 层、native/UoT、多用户）
的 YAML → 公开 SDK → 真实入口 → 固定独立对端验证，含两 owner、HTTP(S) 测速、旧 UDP 跨 reload 新开 IPv6 lane。
固定 Xray 不返回空 XUDP 的行为有同对端独立客户端控制；两个 Python plain/TLS 对端另验证空 XUDP 正向路径。
曾出现的 native/X25519/0-RTT 13 字节 UDP 超时已归因于测试对端：Xray 未指定源地址时绑定双栈 `[::]:0`，Darwin 分配的端口可能已被其他进程的
IPv4 socket 占用，`127.0.0.1` 回包被投给后者。fixture 现将 Xray 的 IPv4 出口固定为 `127.0.0.1`；Solaris 按地址族绑定 UDP，不受影响（详见开发计划 M2 记录）。
失败时的独立短包控制保留相同 peer、参数、target 和 payload，区分控制工具不支持与真实网络失败；失败输出另列出回包端口的全部持有者。
`runtime_acceptance_contract` 另补 WS/WSS 跨更新、UDP A/B/A 与反向首包、错误源/FRAG 和旧控制的新 admission；
`route_acceptance_contract` 使用真实 SDK/系统 resolver 加测试门闩与注入单调时钟，覆盖 DNS 排队、默认 300 秒 idle 和双 owner 准备失败。

宿主临时端口覆盖只作用于 image 中已有 listener ID，并返回 configured/requested/actual 地址。单个物理监听固定一个 worker，
不宣称单端口跨 worker 接纳。通配地址/具体地址的重叠绑定在线更改返回 ENOTSUP，需要停启。
prepared handle 不保活 I/O，stop/destroy 后仍可读取元数据；未提交候选在 stop 后失效。普通 TLS 不自动发现系统根证书。

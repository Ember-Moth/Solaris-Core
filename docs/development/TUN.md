# TUN 接入

在 `.conf` 的 `[Listener]` 配置 `tun`，通过 [C SDK](SDK.md) 按 listener ID 在 prepare 传入 FD 或 packet I/O。完整系统 VPN 必须由宿主配置网络设置、权限、出站保护和平台生命周期；核心不代办。设备与真实栈 stream 始终归同一个 stack owner；使用多个 I/O worker 时，每条流另行固定 flow owner。

```ini
[Listener]
tun0 = tun, stack=lwip, inet4=198.19.0.1/16, inet6=fd00::1/64, mtu=9000, dns-hijack="198.19.0.2:53,[fd00::2]:53"
```

| 参数 | 范围及缺省值 |
| --- | --- |
| `stack` | `lwip`（缺省）或 `system`；未编入的栈返回 ENOTSUP |
| `inet4`, `inet6` | 至少配置一个接口单播地址及 `/prefix`；不接受 scope 或混合地址族 |
| `peer4`, `peer6` | `system` 可选，同族的另一个单播地址，缺省为接口地址加一；宿主负责到 peer 的回注路由 |
| `mtu` | 缺省 9000，最大 65535；lwIP 或启用 IPv6 时至少 1280，纯 IPv4 system 至少 576。宿主应将实际 VPN 接口设为相同 MTU；平台不支持 9000 时两处均显式使用支持的值。 |
| `tcp-flow-limit`, `udp-association-limit`, `udp-mapping-limit` | 缺省 512 / 512 / 64；最小 1，上限为 TCP 60000（lwIP）/64512（system）、UDP 4096、映射 128 |
| `pending-byte-limit`, `pending-packet-limit` | 缺省 262144 字节 / 64 包；范围 65536–16777216 字节 / 1–4096 包 |
| `idle-timeout-ms`, `open-timeout-ms` | 缺省 60000 / 10000 毫秒；范围 1–86400000 / 1–3600000 |
| `dns-hijack` | 可选，1–16 个无重复数字 `IP:port` 目标（IPv6 加方括号；多个用引号括起逗号分隔）；必须启用 `[DNS]`，不能匹配 client upstream |

匹配 `dns-hijack` 目标的 UDP 与 TCP 由同一 DNS client handler 处理，以目标地址/端口作为回复来源；开启 Fake-IP 时使用 engine 的池。其它流量在选路前恢复合成地址到域名；未知或过期映射拒绝，不拨出数字地址。宿主必须通过网络 snapshot 的 socket policy（平台 `prepare_socket` 路径）保护代理与 DNS 上游 socket，避免再次进入隧道。

## 选择协议栈

| backend | TCP 路径 | 使用条件 |
| --- | --- | --- |
| `SOLARIS_TUN_STACK_LWIP` | lwIP 2.2.1 raw TCP 状态机，独立处理握手、窗口、重传和 FIN | 每进程同时一个实例，所有调用固定同一 owner；第二个实例返回 EBUSY，前一个 on_close 后可重建 |
| `SOLARIS_TUN_STACK_SYSTEM` | 改写 IP/端口到本机 TCP listener，再从接受的 socket 恢复原始目标 | 宿主必须先配置接口地址和不同的 peer 地址，以及到 peer 的回注路由；禁止 `include_all_networks`，明确返回 ENOTSUP |

system 的映射仅由合法初始 SYN 建立，绑定源/目标四元组，接受连接时校验 peer 和映射代际；转发时增量更新地址、端口对应的校验和，不重扫 payload。正向按四元组索引，反向按端口索引；查找时拒绝过期映射，定时器批量回收未访问的过期项。正常双向关闭后仍保留映射 120 秒，供内核尾部数据/FIN 重传及迟到 ACK 使用；期间拒绝同 tuple 的新 SYN，普通 idle 不提前回收，也不通过收到报文延长保留期。RST 的序号有效性由系统 TCP 校验，NAT 层不会仅凭 RST 标志关闭流。映射释放后端口再隔离 120 秒，防止旧 TCP 包落入新连接。lwIP 的正常双向关闭保留 TCP 排空及 TIME_WAIT 所需映射；两种栈关闭后保留的槽位均计入 flow_limit，显式关闭入站或 engine stop 会立即回收，不等待 TIME_WAIT。

Apple NetworkExtension 不会把扩展进程自己的流量送进它的隧道，system 的转发 listener 绑定在 TUN 地址上，回包 `A:P → B:natPort` 可能按路由从物理网卡发出，握手无法完成。Apple 宿主须在 options 中填写 utun 的 `interface_index`：system 在 listen 前以 `IP_BOUND_IF` / `IPV6_BOUND_IF` 绑定 listener，accept 出的连接继承该绑定。其他平台的非零值返回 ENOTSUP。UDP、ICMP 和 lwIP 在用户态处理，不受此影响。

lwIP 使用监听配置的 MTU 协商 MSS：MTU 9000 时 IPv4/IPv6 分别最多 8960/8940 B（TCP 选项另占空间），更高 MTU 仍受 lwIP 的 8960 B 编译上限约束。lwIP TCP 接收窗口与发送缓存上限均为 65535 B（约 64 KiB，不使用窗口缩放），不改变 `pending-byte-limit` 的范围或缺省值。两种 backend 共用 TCP relay、UDP association 和异步 route job。TCP 在初始 SYN 捕获 admission，握手后运行 route job；UDP 在首包接纳时固定 admission，目标变化不重新选择既有 association 的 plan。TCP 按 attachment 与四元组分配 flow owner；UDP 按 attachment 与客户端源端点分配，目标 A/B/A 不换 owner。相同 owner 直接调用，共用一套 relay/association；跨 owner 时 TCP 使用预留读 credit 的有界 stream bridge，UDP 使用双向有界消息队列。收到对端确认后才释放已接纳缓冲与 Fake-IP 租约；回复由 stack owner 编码、分片和 emit。停止等待两侧关闭和所有完成，不会向替换后的设备写入旧代际报文。出站自身没有 HALF_CLOSE 能力时，TUN 不能创造该能力。

## 嗅探

在 TUN 监听上加 `sniff=true` 启用（缺省关闭）。TCP 从客户端前缀读取 HTTP/1 Host 或 TLS ClientHello 的可见 SNI；支持分段和跨 TLS 记录。UDP 只嗅探 association 的首个数据报：QUIC v1/v2 从公开 client DCID 导出 Initial 密钥、验证并重组同一数据报内多个 Initial 的 CRYPTO，读取可见 SNI；不等后续数据报、不处理 ECH 内层名称、不重选已固定的 plan。已有显式域名或目标属于 Fake-IP 池时不嗅探；未分配或过期的 Fake-IP 不回退到嗅探。`dns-hijack` 仍直接进入 DNS handler。

| 参数 | 范围及缺省值 |
| --- | --- |
| `sniff-timeout-ms` | TCP 等待首部的期限，1–60000 毫秒，缺省 300；到期沿用原目标 |
| `sniff-prefix-limit` | 1–65536 字节，缺省 16384；TCP 前缀与嗅探临时内存均计入 engine 预算，超过上限的 UDP 数据报不嗅探 |
| `sniff-override-destination` | 缺省 false：嗅探域名参与规则选路，IP 规则及拨号仍用原数字地址；true：使用嗅探域名拨号，IP 规则可按原契约延迟解析 |
| `sniff-http-ports`, `sniff-tls-ports`, `sniff-quic-ports` | 缺省 80 / 443 / 443。可填 1–16 个不重复的端口（多个用引号括起逗号分隔）或 `*`；裁掉的模块不接受对应字段 |
| `sniff-skip` | 最多 16 项，`名称` 精确匹配，`+.名称` 匹配名称及子域；命中即沿用原目标 |

QUIC 最多检查每个数据报的 32 个包、重组 16 KiB CRYPTO；未完成或鉴权失败沿用原目标，不缓存、不猜测其他密钥。UDP override 只更改首目标映射，回复恢复为客户端使用的地址与端口。

前缀耗尽、协议不匹配、没有可用域名或等待超时均使用原目标。出站收到的字节与客户端完全一致，包括超过嗅探上限的后续字节。嗅探配置可随原生配置热更新；同一 attachment 上只影响新接纳的流，SYN 已捕获的视图不变。

## Reload

设备和监听结构不变时复用同一 attachment（包括栈、存量流和 `source_generation`）；新流读取当前配置/策略，旧流保持 admission。栈、地址/前缀、peer、MTU、limits、DNS 劫持目标、framing 或设备变化需要重建。
prepare 只暂存结构性变更（`source_interrupted=1`），可放弃或因 base revision 过旧失败，不影响存量。commit 校验 base 后关闭旧栈并等 owner 关闭屏障，成功启动新的 attachment 才发布。重建会中断存量流；控制快照的监听记录报告 `source_interrupted` 和新的 `source_generation`。失败或取消会尝试恢复仍发布的旧设备，而不是旧流；补偿失败或 stop 优先时不能保证旧设备可用。宿主网络设置始终由宿主负责协调和补偿。

设备在运行中自行关闭（FD 读到 EOF 或出错）时，模块经 `solaris_inbound_services_t.closed` 把关闭状态交回配置层；不是配置层请求的关闭即视为失败：宿主收到一次 `SOLARIS_EVENT_LISTENER`，控制快照中该监听变为 FAILED 并给出 `last_error`。死设备不能被原样复用，宿主需提供新设备（递增 `device_revision`）并重新提交，或 stop/start。

## 内部 packet I/O 契约

模块在目标 owner 初始化 `solaris_tun_options_init`；宿主不直接持有内部 `solaris_tun_t`。内部 options 包括：

- `owner`、`context`、`capture`、`route` 和 `on_close`。
- 至少一个 `address4` / `address6`；不启用的地址族保持 family=0。system 还需要 `peer4` / `peer6`。
- `device.kind=0` 与 `emit`，使用裸 IP 包收发；lwIP 的 MTU 至少 1280；system 的 IPv4 可低至 576，启用 IPv6 时至少 1280。

宿主把输入拷贝或保留到 owner 执行时，再调用 `solaris_tun_input`。输入字节借用到返回；内部 emit 借用裸 IP `solaris_buffer_t`，成功时异步 sink 可以 retain 队列引用，调用方释放自己的引用。SDK 的 `emit` 字节指针仍只借用到回调返回。emit 返回 EAGAIN 表示有界输出拥塞。入站直接持有设备时，设备队列腾出空间即通知 lwIP 重试被阻塞的 TCP 输出，不必等 ACK 或定时器；宿主提供的 packet I/O 回调不提供此通知，仍由 TCP 自己恢复。UDP 不自动重放。input/emit 内同步重入 input 返回 EBUSY，新的包应排队到 owner；emit 内允许关闭。

关闭前停止生产者并排空或撤销宿主排队的输入。排队任务执行时检查宿主保存的 live handle 和 generation，不能捕获裸指针并跨过 on_close 使用。`solaris_tun_close` 开始排空；`on_close` 是内部 device、stack、TCP、UDP 和已接纳 I/O 的最后屏障，返回后句柄失效。宿主自行排队的任务不属于这个屏障。engine stop 使用相同取消路径。

默认上限：512 个 TCP 槽位、512 个 UDP association、每关联 64 个目标映射、256 KiB 待处理字节及 64 个待处理包，idle 60 秒、open 10 秒。lwIP 内部分配也计入 owner budget；预算不等于整个进程 RSS。

## 平台设备

设备公共契约在 `src/contracts/inbound/tun_device.h`。只有显式调用设备 open 才可能创建设备；库不修改系统 MTU、地址、路由、DNS 或代理设置。

| 平台/来源 | options 与行为 |
| --- | --- |
| 已有 POSIX packet fd | `SOLARIS_TUN_DEVICE_FD`；必须已 nonblocking，core dup 并仅关闭副本，宿主保留原 fd；普通文件拒绝 |
| macOS native utun | `SOLARIS_TUN_DEVICE_NATIVE`；使用 PF_SYSTEM/SYSPROTO_CONTROL，读取实际 utun 名；收发处理 4 字节网络序 AF 前缀 |
| iOS / NetworkExtension | native 创建返回 ENOTSUP；使用公开 NEPacketTunnelFlow 的 read/write 包回调接裸 IP 接口。也可使用 `solaris_platform_find_utun` 找到进程已有的 utun fd（不使用私有 KVC）。必须在 `setTunnelNetworkSettings` 完成后查找，之后不得读取 `packetFlow`；返回原 fd、接口名称和索引，宿主负责设置 nonblocking，FD backend 复制 fd |
| Linux native TUN | `SOLARIS_TUN_DEVICE_NATIVE`；打开 `/dev/net/tun`，设置 `IFF_TUN|IFF_NO_PI`，权限由宿主提供 |
| Windows Wintun | `SOLARIS_TUN_DEVICE_WINTUN`；宿主提供匹配架构的可信 DLL 绝对路径；有界 ring 队列和等待线程，关闭先退出/join 等待线程再结束 session/释放 adapter |

FD 的 `SOLARIS_TUN_FRAMING_IP` 表示裸 IP；Apple utun fd 使用 `SOLARIS_TUN_FRAMING_DARWIN`。NEPacketTunnelFlow 交付的包已经是裸 IP，不加 AF 前缀。Wintun DLL 不随 Solaris 分发；打开已有 adapter 时只释放句柄，库新建的 adapter 随关闭移除。

lwIP 可在入站 options 中直接指定 native 设备，成功后通过 `solaris_tun_name` 获取实际名称，宿主再配置网络。system 的 listener 必须绑定已配置地址，因此单阶段 `native/Wintun + system` 明确返回 ENOTSUP。接入 system 的顺序是：宿主先通过设备 API 打开接口、取得设备名称并配置地址/peer/路由，再用预配置 FD 或 packet I/O 创建入站。packet I/O 模式的 emit 转发到设备 write；设备 on_packet 在入站就绪后才调用 input。设备关闭与宿主配置回滚由宿主协调。

出站 socket 的保护/路由绕行使用已有 dialer preparation 服务；否则可能把代理服务器连接重新送入 TUN。iOS `includeAllNetworks` 使用 lwIP，不悄悄切换到不兼容的 system backend。

## 报文范围

IPv4/IPv6 TCP、UDP 校验总长度、校验和及支持的扩展头。两种 TCP 栈仍在 TUN 入站边界拒绝坏校验包，重写后不再全量求和。IPv4 source-route、IPv6 routing/fragment/AH/ESP、输入 IP 分片明确拒绝，不声称重组。UDP 支持空包与多目标固定 association；超过 MTU 的 UDP 回复分片输出，部分输出失败视为丢包，不重放已输出片段。ICMP echo 只回复配置的接口地址，不伪造远端可达性；ICMP 错误转译及 PMTU discovery 尚未实现。

## 构建与验证

`SOLARIS_ENABLE_SNIFF_HTTP/TLS/QUIC` 分别裁剪对应嗅探器；QUIC 依赖 BoringSSL，`SOLARIS_ENABLE_TLS=OFF` 时随 TLS 裁剪。HTTP/1 与 TLS SNI 的纯解析器不依赖 BoringSSL。同一 TLS-off 构建也裁剪依赖 TLS carrier 的 `proxy_transport` 和其 VLESS/Shadowsocks/AnyTLS 模块，以及 DoT/DoH。
`SOLARIS_ENABLE_TUN`、`SOLARIS_ENABLE_TUN_LWIP`、`SOLARIS_ENABLE_TUN_SYSTEM` 默认开启。关闭 TUN 会同时裁剪两种栈；关闭 lwIP 后不链接其依赖。lwIP revision、archive SHA256 与 sing-tun v0.9.6 参考 revision 固定在 `dependencies/lock.json`。lwIP 使用私有符号前缀，BSD 许可证随 SDK 安装；sing-tun 是平台行为与 system NAT 的参考，不链接其 Go runtime。

本机组件测试入口：`ip_packet_contract`、`tcp_relay_contract`、`stream_bridge_contract`、`tun_udp_bridge_contract`、`sniff_parser_contract`、`tun_inbound_contract`、`tun_lwip_contract`、`tun_system_contract`、`tun_fd_contract`、`tun_wintun_contract`。公开 SDK：`tun_sdk_lwip_contract`、`tun_sdk_system_contract`、`tun_sdk_sniff_contract`、`tun_sdk_quic_sniff_contract`、`tun_sdk_fd_contract` 与 TUN-off 的 `tun_sdk_trim_contract`。`tun_apple_contract` 验证没有 utun 时的结果，只有 root macOS 会用内部 native 路径另创设备测试发现。

Linux 真实设备测试默认打印 `SKIP`。在已配置构建（两种栈均启用）的 Linux VM 上，以 root 执行：

```sh
SOLARIS_TEST_REAL_TUN=1 ctest --test-dir build -R '^tun_linux_real_contract$' -V
```

需要 `/dev/net/tun`、`unshare`（util-linux）、`ip`（iproute2）和创建网络命名空间的权限。测试在自己的新 network namespace 内配置地址/路由，通过 SDK 采用真正的 TUN FD，并分别执行两种栈的 DNS 劫持、Fake-IP、TCP/UDP echo，并用两个 I/O worker 测试数字 TCP 地址的 TLS SNI 选路（编入 TLS 嗅探器时执行）；不会改调用者所在命名空间的设置。实际证据见 [开发计划](DEVELOPMENT_PLAN.md)。Apple Extension 真机、Wintun 驱动、语言绑定与设备生命周期仍需单独验收。

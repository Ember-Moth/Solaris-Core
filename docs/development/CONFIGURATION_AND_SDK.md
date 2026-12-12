# 原生配置与宿主 SDK

Solaris Conf v1 是当前字节/文件入口的原生格式。下面第 1–2 节定义已实现的语法、字段和编译边界；
第 3–7 节同时保留后续 DNS/TUN/平台能力的设计方向，具体状态见 [开发计划](DEVELOPMENT_PLAN.md)。
公开调用和生命周期约定见 [SDK](SDK.md)。

## 1. Solaris Conf v1

采用 INI-like 分节和逐行声明，借鉴 Surge 的[书写形式](https://manual.nssurge.com/profile/format.html)。
语义由 Solaris 定义，不承诺 Surge 或 mihomo 文件兼容。文件扩展名不参与格式探测；字节与文件入口均只接受本规范。

### 1.1 词法与诊断

- 输入必须为 UTF-8，允许文件开头的 BOM；接受 LF/CRLF，不接受单独 CR、NUL、其他控制字节或中间 BOM。列号从 1 开始，按 UTF-8 字节计数。
- 段名使用下表的精确拼写，每个段最多一次。段前允许空白，段标题内不加空白。字段与名称区分大小写；节点、组、监听和认证 profile 名称支持 UTF-8，长度为 1–127 字节。
- 行首/行尾未引用的空格与 tab 被 trim。双引号覆盖整个 token；只定义 `\"` 和 `\\` 转义，其他转义与拼接引号报错。引号内空白保留，`""` 表示显式空字符串。
- `名称 = 值` 在引号外第一个等号处分隔；列表在引号外的逗号处分隔；参数在引号外第一个等号处分隔。参数值中的后续等号属于内容。没有 YAML 隐式类型、anchors、merge 或变量展开。
- `#`、`;`、`//` 可在行首或引号外且前有空白处开始注释。`https://x/a#fragment` 不被截断；含空白加注释字符、逗号、引号的凭据必须引用。`#!include` 等 `#!` 指令明确返回不支持。
- 字段 schema 决定类型，引用不会改变类型：`true` 与 `"true"` 在布尔字段中都为 true；仅接受小写 true/false。无符号整数仅接受十进制数字，前导零仍按十进制；不接受正负号、下划线、十六进制或单位后缀。字符串中的 `00123`、`true`、`null` 均原样保留。
- 未知段/字段/能力返回 `SOLARIS_ENOTSUP`；语法、重复项、缺失字段、值或引用错误返回 `SOLARIS_EINVAL`；输入/结构限额返回 `SOLARIS_EOVERFLOW`；总内存预算或分配失败返回 `SOLARIS_ENOMEM`。
- 词法诊断使用 PARSE 阶段，字段/模型诊断使用 NORMALIZE 阶段；包含 source、段/条目/字段路径与行列。重复键另给出首次位置。诊断不包含凭据原文或未知字段原文。

### 1.2 段与入口

| 段 | 内容 | 支持状态 |
| --- | --- | --- |
| `[General]` | 版本、初始模式、默认认证 profile | 必须出现 |
| `[Proxy]` | 命名出站记录 | direct、reject、socks5、ss、vless、anytls、trojan、naive；可用 `underlying-proxy` 组成代理链；受构建裁剪约束 |
| `[Proxy Group]` | 命名策略组 | `select`、`url-test`、`fallback`、`load-balance`，支持无环嵌套及独立裁剪 |
| `[Rule]` | 有序规则行 | 基础 matcher 与唯一且末尾的 FINAL |
| `[Listener]` | 命名入站模块实例 | http、socks5、mixed、dns、tun、tproxy；受构建裁剪约束 |
| `[Authentication]` | 命名用户密码集合 | 可被 General 和支持认证的入站模块引用 |
| `[DNS]` | 内部 DNS 服务配置 | 数值上游 URI、解析角色与继承、出口、多上游并发、hosts/cache；详见 1.7 |
| `[DNS Policy]` | 有序域名策略 | 按域名/后缀选择有序上游列表；详见 1.7 |
| `[Host]` | 数值地址集合或域名别名 | 双栈、多地址、别名与循环检测 |

`[TUN]`、远程 include、脚本、MITM、托管 profile、Provider 与未列出的段不被接受。
TUN 接入由 `[Listener]` 的 `tun` 类型声明，独立 `[TUN]` 段不被接受。

### 1.3 General

| 字段 | 值与缺省 | 空值/零值 |
| --- | --- | --- |
| `config-version` | 必填，精确值 `1` | 其他值拒绝 |
| `mode` | `rule`（缺省）、`global`、`direct` | 空值拒绝 |
| `authentication` | 支持认证的入站模块缺省使用的 `[Authentication]` profile；缺省或 `""` 无认证 | 不接受不存在的 profile |
| `global-bypass-private` | `true`（缺省）或 `false`：global 模式下私有与特殊目的地是否直接走 DIRECT（见下） | 只接受 true/false |

所有监听只在 `[Listener]` 中声明。要禁用某个监听，应移除该条目。

rule 模式要求 `[Rule]`；direct/global 可以不带规则。没有规则的配置不能通过控制 API 切到 rule。
reload 保留当前模式：若提交时仍为 rule 而候选没有规则，提交失败并保留旧配置；不隐式重置模式或补入 Direct。

global 模式不看规则，流量交给 `GLOBAL` 的当前选择（成员见 1.5）。`global-bypass-private=true` 时，以下目的地先改走 DIRECT：

- IPv4：回环 127.0.0.0/8，RFC 1918 的 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16，链路本地 169.254.0.0/16，CGNAT 100.64.0.0/10，组播 224.0.0.0/4，受限广播 255.255.255.255；
- IPv6：回环 ::1，链路本地 fe80::/10，ULA fc00::/7，组播 ff00::/8；IPv4 映射地址按其中的 IPv4 地址判断；
- 名称：`localhost` 与 `*.local`（按规则相同的大小写与尾点规范化）。

判断对象是实际拨号的目的。Fake-IP 地址先恢复为域名，再按域名判断；合成地址本身从不按地址绕过，即使地址池位于私有网段，没有映射的合成地址照常失败关闭。
只用于选路的嗅探名称不改变拨号目的，仍按原数值地址判断；覆盖目的的嗅探按名称判断。UDP association 与规则一样按首个目的决定。
裁掉 DIRECT 的构建无处可绕，全部交给 GLOBAL。该字段只影响 global 模式，经控制 API 切到 global 时同样按当前配置生效。

### 1.4 Proxy

```ini
[Proxy]
Local = direct, udp-relay=true
Blocked = reject
Node = ss, proxy.example.com, 443, encrypt-method=aes-128-gcm, password="example-password", udp-relay=true
Edge = trojan, proxy.example.com, 443, password="example-password", tls-server-name=proxy.example.com, udp-relay=true
HK = naive, hk.example.com, 443, username=user, password="pass", tls-server-name=hk.example.com, udp-relay=true
```

远程协议的前三个位置依次为协议、地址、端口；direct/reject 只有协议位置。地址是数值 IP 或域名，端口 1–65535。
协议词之后、第一个 `参数=值` 之前不含引号外 `=` 的项是位置参数；协议是否接受地址与端口由该协议决定，多给或少给都在编译时报错。
未知协议与本次构建裁掉的协议报同一条 ENOTSUP（unknown or disabled in this build）。其余均为不重复的 `参数=值`。公共参数 `udp-relay` 控制配置的实际 UDP 能力：direct/reject 缺省 true，其他协议缺省 false。
远程协议还可用公共参数 `underlying-proxy` 经另一节点或组连接自己的服务器（代理链，见本节末）。
远程协议可填 `network=tcp`，缺省或空字符串均使用 TCP；`network=xhttp`、`ws`、`httpupgrade`、`grpc` 由 VLESS、Trojan 接受（见下文 XHTTP 与 WS/HTTP Upgrade/gRPC），其他协议在该字段返回 ENOTSUP；未知或已裁剪的 carrier 返回不支持。direct/reject 只接受 udp-relay。
内置 `DIRECT`、`REJECT` 以及自动生成的 `GLOBAL` 是保留名称，即使裁剪对应模块也不能重新定义；节点与组共用名称空间。
关闭 `SOLARIS_ENABLE_DIRECT` 或 `SOLARIS_ENABLE_BLOCK` 只会移除对应的内置出站。未引用它的配置仍可编译、运行；
`mode=direct` 以及规则（含 `FINAL`）、组成员或 DNS `egress` 对已裁剪出站的引用会在对应字段报 `SOLARIS_ENOTSUP`。

| 协议 | 字段、单位和缺省 |
| --- | --- |
| socks5 | 可选 `username`、`password` 必须成对出现，各为 1–255 字节；无字段表示无认证 |
| ss | 必填 `encrypt-method`、`password`；支持现有 AEAD/2022 密钥校验。`udp-over-tcp` 缺省 false；启用时必须显式 `udp-over-tcp-version=2`，无 v1 |
| vless | 必填 `uuid`，32 位十六进制或标准带连字符格式。`tls` 缺省 false，`encryption` 缺省/`none` 为无协议加密。`flow` 缺省/空为基础 VLESS，可用 `xtls-rprx-vision` 或 `xtls-rprx-vision-udp443`，必须有 TLS 或 VLESS encryption。`tls-server-name` 只在 TLS 开启时接受；`packet-encoding` 缺省或 `xudp`；可用 `network=xhttp/ws/httpupgrade/grpc` |
| anytls | 必填 `password`，可选 `tls-server-name`，始终使用 TLS（不接受 `tls` 字段）。`idle-session-timeout-ms` 与 `idle-session-check-interval-ms` 各缺省 30000，范围 1–3600000 毫秒；小值按原值生效，0 拒绝。`min-idle-session` 缺省 0，范围 0–64；每节点会话上限固定为 64 |
| trojan | 必填 `password`（1–1024 字节），始终使用 TLS（不接受 `tls` 字段）。可选 `tls-server-name`，缺省用节点地址校验证书。`udp-relay` 缺省 `false`，显式设为 `true` 才启用 Trojan UDP；可用 `network=xhttp/ws/httpupgrade/grpc` |
| naive | 可选 `username`、`password`，必须成对，分别 1–255 字节；不接受控制字符，用户名另禁止冒号；都省略时不发送 Basic 认证。始终使用 TLS（不接受 `tls` 字段），`tls-server-name` 缺省用节点地址；`udp-relay` 缺省 `false`，设为 `true` 时使用 UoT v2 |

密码与 SS 密钥文本上限 1024 字节，VLESS encryption 文本上限 16383 字节。
本节之外的字段（包括拨号器的绑定地址、队列与超时）都不是节点字段，按未知字段拒绝。
字段诊断的路径为 `Proxy[序号].字段名`，行列号指向出错的 token；同一记录的多个错误一并报告；未知字段的路径为 `Proxy[序号].unknown-field`。
普通 TLS 默认信任操作系统的根证书库（可裁剪模块 `tls_system_roots`），宿主 prepare 的 PEM 参数追加到其上；宿主可要求只用 PEM，裁掉该模块时也只用 PEM，规则见 [SDK 的 TLS 信任](SDK.md#代理配置的准备与提交)。配置不读取证书或私钥，不接受关闭证书验证的开关（没有 `skip-cert-verify`）。普通 TLS 出站和 DoT/DoH 可使用 engine 内存中的会话票据恢复连接，但不发送 0-RTT。stop 或提交不同的 `network_revision` 会清空票据；新的信任对象不沿用旧票据。Chrome 线路上的信任锚 ID 仅供对端选择证书链，不改变验证；如果对端选择的链不受信任，连接失败，不移除扩展重试。没有额外配置项。
协议组合和独立对端范围见 [能力矩阵](COMPATIBILITY.md)。

**Trojan。** UDP 使用 Trojan 自身的 TLS 流内报文格式，不使用原生 UDP、UoT 或 XUDP；每个 datagram 通道可复用同一条 TLS 流发送不同目的报文，支持 IPv4、IPv6 与域名。协议没有认证确认帧：本地打开通道成功不能证明密码正确，错误凭据可能表现为对端提前关闭。
`SOLARIS_ENABLE_TROJAN=OFF` 或关闭 TLS 会裁掉该模块。

**NaiveProxy（`naive`）。** 使用 TLS 上的 HTTP/2 CONNECT，ALPN 提供 `h2,http/1.1` 但只接受 `h2`，不回退到 HTTP/1.1 或 QUIC。每个 owner 的出站实例复用连接（每条最多 100 个 CONNECT 子流、实例最多 4 条连接，空闲 30 秒关闭）。UDP 通过 CONNECT 到 `sp.v2.udp-over-tcp.arpa:0` 的 UoT v2 承载，支持多目的、IPv4/IPv6 和域名，不直接拨号到该特殊域名。

首次有效 200 前提交的 CONNECT 分别等待自己的 200，之后才发送 DATA。探测完成后，新 CONNECT 用该执行器此代理最近一次有效 200 的 padding 模式，可在自己的 200 前写入（fast open）；仅重连不重新探测。这不代表代理已认证或隧道已建立。若响应模式与提前编码的上行 DATA 不同，关闭本流，不重放；尚未编码时可切换模式。后续拒绝、复位及连接错误会异步关闭通道，已发送数据可能到达代理，不能当作撤回。`SOLARIS_ENABLE_NAIVE=OFF`，或关闭 TLS、HTTP/2、共享 proxy transport 时裁掉。线格式及对端限制见 [Naive HTTP/2 基线](TLS_BACKEND.md#naive-http2-connect)。

**出站 TLS + REALITY。** 支持 TLS 的共享出站载体（如 VLESS、AnyTLS、Naive）见到下列任一 `reality-*` 字段即选择 REALITY。VLESS 不必另填 `tls=true`，但不得填 `tls=false`；AnyTLS 与 Naive 仍不接受 `tls`。

```ini
[Proxy]
Edge = vless, proxy.example.com, 443, uuid=00112233-4455-6677-8899-aabbccddeeff, flow=xtls-rprx-vision, tls-server-name=www.example.com, reality-public-key=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo, reality-short-id=0102030405060708
```

| 字段 | 校验与缺省 |
| --- | --- |
| `tls-server-name` | 必填，伪装站点的 ASCII DNS 名称（最长 253 字节，IDN 使用 A-label），用于 SNI；不接受 IP、通配符或末尾点。实际拨号仍使用节点地址与端口 |
| `reality-public-key` | 必填，服务端 32 字节 X25519 公钥的无填充 base64url（43 字符） |
| `reality-short-id` | 0–16 位十六进制字符，必须是偶数位（不分大小写）；不足 8 字节时右补零，省略或 `""` 均为全零 |
| `reality-key-share` | 缺省 `hybrid+x25519`（先发送 X25519MLKEM768，再发送 X25519，用后者做 REALITY 认证）；`hybrid` 仅发送混合 share，并用其中的 X25519 部分认证；`x25519` 仅用于支持独立 X25519 的服务端，当前固定 Xray 不接受此模式 |

REALITY 仅使用 TLS 1.3，禁用会话恢复，不需要宿主 PEM 信任链。公钥、short ID 或客户端时钟不符合服务端要求时，或对端只返回正常站点证书时，连接失败且不发送代理数据，不回退到普通 TLS，也不实现 spider 抓取。ClientHello 使用[固定的共享出站基线](TLS_BACKEND.md#固定的出站-clienthello)，不增加指纹配置字段；不实现附加 ML-DSA 证书扩展验证。
VLESS 可组合 Vision 与 XUDP，AnyTLS 可使用 UoT；UDP 仍须启用 `udp-relay=true`。`SOLARIS_ENABLE_REALITY=OFF` 或关闭 TLS 会裁掉 REALITY；此时配置该字段，或在不支持 TLS 的出站中填写该字段，编译返回 ENOTSUP。

**XHTTP（`network=xhttp`）。** VLESS 与 Trojan 可把 TLS/REALITY 字节流换成 Xray XHTTP（splithttp），字段与行为对齐固定的 Xray v26.10.31。
只走 HTTP/2：必须有 TLS（VLESS 需 `tls=true`）或 REALITY，ALPN 提供 Chrome 的 `h2,http/1.1`，接受 `h2` 或未选 ALPN；HTTP/2 使用固定 Chrome 159 的 SETTINGS 与头字段顺序。
不支持 HTTP/1.1、HTTP/3、`downloadSettings`（上下行分离）与 XHTTP 入站。未选 `network=xhttp` 时 `xhttp-*` 按未知字段拒绝；仅服务端使用的 Xray 字段（如 `scMaxBufferedPosts`、`noSSEHeader`）不接受。

```ini
[Proxy]
Edge = vless, proxy.example.com, 443, uuid=00112233-4455-6677-8899-aabbccddeeff, tls=true, tls-server-name=proxy.example.com, network=xhttp, xhttp-path=/assets, xhttp-mode=packet-up, packet-encoding=xudp, udp-relay=true
```

区间字段接受整数或 `a-b`（可用负数哨兵如 `-1`，倒序自动交换），每次使用时按 Xray `RandBetween` 取值：`[a, b)`，`a=b` 或相差 1 时取 `a`。

| 字段（Xray 名） | 值与缺省 |
| --- | --- |
| `xhttp-host`（host） | 缺省 `tls-server-name`，再缺省节点地址；作为 `:authority`，不附加端口 |
| `xhttp-path`（path） | 缺省 `/`，可带 `?query`；路径按 Go `EscapedPath` 转义，session/seq 放在路径时补尾部 `/`；查询须为可见 ASCII 且不含 `#` |
| `xhttp-mode`（mode） | `auto`（缺省）、`packet-up`、`stream-up`、`stream-one`；auto 在 TLS 上为 packet-up，在 REALITY 上为 stream-one |
| `xhttp-headers`（headers） | `名称: 值`，以 `\|` 分隔；不接受 host、content-length 与 HTTP/2 连接头。无 User-Agent 或值为 `chrome` 时加固定 Chrome 159 的 fetch 伪装头（UA、`sec-ch-ua*`、`sec-fetch-*`，以及未设置时的 accept/cache-control/pragma/priority）；其他 UA 原样发送且不加伪装；`firefox`、`safari`、`edge`、`curl`、`golang` 关键字返回 ENOTSUP |
| `xhttp-padding-bytes`（xPaddingBytes） | 缺省 `100-1000`，不可关闭，上限 4096 |
| `xhttp-padding-obfs-mode`（xPaddingObfsMode） | 缺省 `false`：填充放在 `Referer` URL 的 `x_padding`；`true` 时由下面三项决定 |
| `xhttp-padding-key` / `xhttp-padding-header` | 缺省 `x_padding` / `X-Padding` |
| `xhttp-padding-placement` | `queryInHeader`（缺省）、`header`、`cookie`、`query` |
| `xhttp-padding-method` | `repeat-x`（缺省）、`tokenish`（base62，HPACK Huffman 长度落在目标 ±2 字节内） |
| `xhttp-uplink-http-method`（uplinkHTTPMethod） | 缺省 `POST`，转为大写；`GET` 仅用于 packet-up |
| `xhttp-session-id-placement` / `xhttp-seq-placement` | `path`（缺省）、`cookie`、`header`、`query`；键缺省 header 为 `X-Session`/`X-Seq`，cookie/query 为 `x_session`/`x_seq`（`xhttp-session-id-key` / `xhttp-seq-key`） |
| `xhttp-session-id-table` / `xhttp-session-id-length` | 预置表名（`Base62`、`hex`、`number` 等）或由字母、数字、`-._~` 组成的表；组合数须不少于 2^31，长度下限大于 0、上限小于 128；不设表时为 UUIDv4 |
| `xhttp-uplink-data-placement`（uplinkDataPlacement） | `auto`（缺省，客户端即 body）、`body`、`header`、`cookie`；后两者仅 packet-up，数据为 base64url 分片，键缺省 `X-Data`（`X-Data-0`…）/ `x_data`（`x_data_0`…），由 `xhttp-uplink-data-key` 改名 |
| `xhttp-uplink-chunk-size`（uplinkChunkSize） | 缺省 cookie `2048-3072`、header `3000-4000`，否则同单个 POST 上限；下限不足 64 时修正为 64 |
| `xhttp-no-grpc-header`（noGRPCHeader） | 缺省 `false`：stream-one/stream-up 的上传请求带 `Content-Type: application/grpc` |
| `xhttp-sc-max-each-post-bytes`（scMaxEachPostBytes） | 缺省 `1000000`，下限须大于 0；每条流取一次，作为 packet-up 单个 POST 的上限 |
| `xhttp-sc-min-posts-interval-ms`（scMinPostsIntervalMs） | 缺省 `30`；相邻 POST 发出时刻的最小间隔，每次重新取值；POST 不等上一个的响应。上限为 0（含单值 `0`）按 Xray 回到缺省 30，要不等待须写下限为 0 的范围，如 `0-1`。请求/回显负载下每轮约等一次间隔 |
| `xhttp-xmux-max-concurrency` | 每条连接同时承载的 XHTTP 流上限；不能与 max-connections 同时设置 |
| `xhttp-xmux-max-connections` | 连接数未达到前总是新建连接 |
| `xhttp-xmux-c-max-reuse-times` | 单条连接可被选中的次数 |
| `xhttp-xmux-h-max-request-times` | 单条连接承载的 HTTP 请求数（每个 GET/POST 计一次） |
| `xhttp-xmux-h-max-reusable-secs` | 连接建立后可被选中的秒数 |
| `xhttp-xmux-h-keep-alive-period` | 秒；`0` 为 45 秒，负数关闭；连续该时长未收到帧即发 PING，15 秒无 ACK 关闭连接 |

六个 XMUX 字段都未出现时使用 Xray 缺省：max-connections `3`、h-max-request-times `600-900`、h-max-reusable-secs `1800-3000`；出现任一字段即只用显式值，其余不限。
XMUX 池属于每个 owner 上的出站实例，多 worker 时各自计数；没有请求的连接 300 秒后关闭，GOAWAY 或出错的连接不再被选中。
packet-up 的写入先进入有界缓冲（容量为单个 POST 上限减 8 KiB，空缓冲总能接受一次写入），POST 按 seq 从 0 依次发送：上一个请求体写完并满足间隔后才发下一个，不等待响应；
单个请求失败或非 200 时关闭整条流，不重放。packet-up 没有半关闭标记，shutdown 在缓冲数据全部 POST 后完成；stream-up 的上传响应结束后上传方向关闭。
每个请求头都编在一个 HTTP/2 HEADERS 帧内（不超过 16379 字节、64 个字段）：编译时按填充、header/cookie 上传数据等最坏情况检查，超出返回 EOVERFLOW。不发送 accept-encoding。

Vision 可配在 XHTTP 上。配合 VLESS encryption 时，padding 与跳过加密层的直通切换照常工作，内核 splice 不可用；没有 encryption 时与 Xray 一致不可用（Xray 出站拒绝 TCP，入站拒绝 TCP 与 XUDP Mux），
TCP 与 UDP 打开都返回 ENOTSUP。VLESS encryption、XUDP 与 Trojan UDP 都可走 XHTTP。`SOLARIS_ENABLE_XHTTP=OFF`，或关闭 TLS、HTTP/2、共享 proxy transport 时裁掉，此时 `network=xhttp` 返回 ENOTSUP。

**WS、HTTP Upgrade 与 gRPC（`network=ws` / `httpupgrade` / `grpc`）。** VLESS 与 Trojan 可把字节流换成 Xray 的这三种传输，字段与行为对齐固定的 Xray v26.10.31；三者各是独立模块，WS 与 HTTP Upgrade 共用 HTTP/1.1 Upgrade 握手。TLS 可选（VLESS `tls=true`，Trojan 始终 TLS），也可走明文。REALITY 只用于 gRPC：与 Xray 一致，ws/httpupgrade 配 REALITY 在 `network` 字段返回 ENOTSUP。

```ini
[Proxy]
WS = vless, proxy.example.com, 443, uuid=00112233-4455-6677-8899-aabbccddeeff, tls=true, network=ws, ws-path=/ray, ws-host=cdn.example.com
GRPC = trojan, proxy.example.com, 443, password="example-password", network=grpc, grpc-service-name=tun, udp-relay=true
```

| 字段（Xray 名） | 值与缺省 |
| --- | --- |
| `ws-host` / `httpupgrade-host`（host） | 缺省 TLS 时为 `tls-server-name`（再缺省节点地址），明文为节点地址；作为 `Host` 与 `Origin`，节点端口不是 443（TLS）/80（明文）且值里没有端口时按 Chrome 附加 `:端口`；IPv6 加方括号 |
| `ws-path` / `httpupgrade-path`（path） | 缺省 `/`，不以 `/` 开头时补上；不接受控制字符与 `#`，查询须为可见 ASCII。按 Xray 去掉全部 `ed=` 查询参数（两端都去掉，路径仍匹配），但**不发送早期数据**。ws 按 Go `url.Parse`/`EscapedPath` 编码路径并保留查询；httpupgrade 与 Xray 一样把整个字符串作为路径转义（`?` 为 `%3F`） |
| `ws-headers` / `httpupgrade-headers`（headers） | `名称: 值`，以 `\|` 分隔，名称不分大小写且不能重复。不接受 host（用 host 字段）、Connection、Upgrade、`Sec-WebSocket-*`、Content-Length、Transfer-Encoding、TE、Trailer、Keep-Alive。同名的 Chrome 模板字段（Pragma、Cache-Control、User-Agent、Origin、Accept-Encoding、Accept-Language）原位替换值，空值表示省略该字段；其他字段放在 Accept-Language 之后（Chrome 放 Cookie 的位置）。User-Agent 为 `chrome` 时同缺省，`firefox`、`safari`、`edge`、`curl`、`golang` 返回 ENOTSUP |
| `grpc-service-name`（serviceName） | 缺省空串（路径 `//Tun`）；普通名称按 `url.PathEscape` 后为 `/<名称>/Tun`；以 `/` 开头为 Xray 自定义路径 `/a/b/流名`，`流名1\|流名2` 分别用于 Tun 与 TunMulti |
| `grpc-multi-mode`（multiMode） | 缺省 `false`；`true` 时请求 TunMulti 路径（MultiHunk）。两种模式的接收都接受重复的字段 1 |
| `grpc-authority`（authority） | 缺省同 Xray：TLS 时为 `tls-server-name`（数字地址时为 `地址:端口`），明文且节点为域名时为域名，REALITY 或其他情况为 `节点:端口` |
| `grpc-user-agent`（user_agent） | 缺省或 `chrome` 为固定 Chrome 159 Windows UA；`firefox`、`safari`、`edge`、`curl`、`golang` 返回 ENOTSUP；其他值原样发送 |
| `grpc-idle-timeout` / `grpc-health-check-timeout`（idle_timeout / health_check_timeout） | 秒，缺省 0（不发 PING）。任一非零即按 grpc-go 开启保活：连续该时长（不足 10 秒按 10 秒）未收到帧时发 PING，`health-check-timeout` 秒（0 为 20 秒）内无 ACK 关闭连接 |

不接受 Xray 的 `heartbeatPeriod`、`acceptProxyProtocol`、`initial_windows_size`（会改变 Chrome SETTINGS）与 `permit_without_stream`；未选对应 network 时这些前缀字段按未知字段拒绝。

握手与 Chrome 伪装：TLS ALPN 对 ws/httpupgrade 只提供 `http/1.1`（提供 `h2` 时服务端可能选中 HTTP/2，升级随之失败），请求字段顺序与取值固定为 Chrome 159 的 WebSocket 开场握手，见 [WebSocket 与 HTTP Upgrade 握手](TLS_BACKEND.md#websocket-与-http-upgrade-握手)。握手响应必须是 101；ws 还校验 `Sec-WebSocket-Accept`，响应接受压缩扩展或子协议时失败。gRPC 只走 HTTP/2，使用 Chrome 159 的 SETTINGS、窗口与伪字段顺序，但 gRPC 请求本身不是浏览器能发出的流量，见 [gRPC](TLS_BACKEND.md#grpc)。

运行行为：ws/httpupgrade 每条流一条连接，握手完成（含 101）后才报告打开，受拨号超时约束。ws 每次写入一个带随机掩码的二进制帧；接收时按流交付数据帧（含分片的文本/二进制消息），自动回应 ping 与关闭帧，服务端帧带掩码、使用保留位或非法分片时关闭连接。WebSocket 没有半关闭，ws 的写方向关闭只在本地生效（与 Xray 客户端一致不发送关闭帧）；httpupgrade 升级后是原始字节流，写方向关闭照常传给载体。gRPC 每条流是共享 HTTP/2 连接上的一个 POST：每个 owner 的出站实例复用连接，单条最多 1024 个流，满或收到 GOAWAY 时新建连接，没有请求的连接 30 分钟后关闭；每次写入编为一个或多个 gRPC 消息（单个消息体最多 1 MiB，接收上限 4 MiB），不压缩；响应须为 200 与 `application/grpc`，trailers（或 trailers-only 响应）的 `grpc-status` 非 0 时关闭流。gRPC 响应头随服务端第一条消息到达（VLESS/Trojan 要等目标回包），因此打开不等待响应头，只受连接建立的拨号超时约束。

Vision 规则同 XHTTP：配合 VLESS encryption 可用（无 splice），没有 encryption 时 TCP 与 UDP 打开都返回 ENOTSUP。VLESS encryption、XUDP 与 Trojan UDP 都可走这三种网络。`SOLARIS_ENABLE_WS`、`SOLARIS_ENABLE_HTTPUPGRADE`、`SOLARIS_ENABLE_GRPC` 分别裁剪对应模块（关闭 TLS 或共享 proxy transport 时三者都裁掉，关闭 HTTP/2 时裁掉 gRPC）；两个 HTTP/1.1 网络都关闭时共享握手模块不再构建。被裁剪的网络在 `network` 字段返回 ENOTSUP。

**SS + ShadowTLS v3。** `shadow-tls-*` 字段启用此流插件；`plugin` / `plugin-opts` 不接受，也不启动外部进程。

```ini
[Proxy]
Edge = ss, proxy.example.com, 443, encrypt-method=2022-blake3-aes-128-gcm, password=SUlJSUlJSUlJSUlJSUlJSQ==, shadow-tls-password=example-password, shadow-tls-sni=www.example.com, shadow-tls-version=3
```

| 字段 | 校验与缺省 |
| --- | --- |
| `shadow-tls-password` | 必填，1–1024 字节；独立于 SS 的 `password` |
| `shadow-tls-sni` | 必填，最长 253 字节的 ASCII DNS 名（IDN 需用 A-label），不接受 IP、通配符或末尾点；同时用于 SNI 与证书校验 |
| `shadow-tls-version` | 缺省 `3`；只支持 `3`，其他整数返回 ENOTSUP |
| `shadow-tls-strict` | 缺省 `true`；`false` 返回 ENOTSUP，不允许回退 |

实际拨号仍使用节点的地址与端口；伪装站点的证书链须受 prepare 的信任（系统库或宿主 PEM）认可。握手要求 TLS 1.3、证书链和名称匹配、ShadowTLS 鉴权；失败时不发送 SS 数据。
插件承载 TCP 以及启用后的 UoT v2；原生 SS UDP 仍直接发往节点端口。UDP 还须显式启用 `udp-relay=true`。
`SOLARIS_ENABLE_PLUGIN_SHADOW_TLS=OFF` 或关闭 TLS 会裁掉插件；此时 SS 节点的插件字段在编译时返回 ENOTSUP。

**代理链（`underlying-proxy`）。** 远程协议节点用 `underlying-proxy=名称` 指定它的下层：该节点到自己服务器的连接经所指的节点或策略组建立，而不是直接拨号。名称沿用 Surge 的写法。

```ini
[Proxy]
Relay = ss, relay.example.com, 8388, encrypt-method=aes-128-gcm, password="relay-password", udp-relay=true
Exit = vless, exit.example.com, 443, uuid=00112233-4455-6677-8899-aabbccddeeff, tls=true, packet-encoding=xudp, udp-relay=true, underlying-proxy=Relay
Far = trojan, far.example.com, 443, password="example-password", underlying-proxy=Exit
Edge = trojan, edge.example.com, 443, password="example-password", underlying-proxy=Relays

[Proxy Group]
Relays = select, Relay, DIRECT
```

经 `Far` 的流量依次经过 Relay → Exit → Far → 目标；`Edge` 的下层由组 `Relays` 的当前选择决定。

编译规则：

- 只有带地址与端口的远程协议（socks5、ss、vless、trojan、anytls、naive）接受该字段；direct/reject 记录填写时报 EINVAL。值是节点或组名（1–127 字节，可前向引用）；空值或未知名称报 EINVAL，引用已裁剪的 DIRECT/REJECT 报 ENOTSUP。诊断路径为 `Proxy[序号].underlying-proxy`，行列号指向名称。
- 直接指向 DIRECT、REJECT 或其他本地出站（direct 类型节点）没有意义，报 EINVAL。它们只能作为组成员出现：组选中 DIRECT 时节点自己拨号服务器（与不写该字段相同），选中 REJECT 时打开以 EACCESS 失败。
- 节点经下层、组经成员组成一张引用图，编译时拒绝其中的任何环（EINVAL）：经节点回到自己、经组成员回到自己（GLOBAL 包含全部组与节点，因此不能作下层）都算。诊断指向环上第一个链式节点。
- 一条链最多 8 个节点（7 个下层跳），按经组展开后的最长路径计算，超过报 EINVAL。
- 每个链式节点按下层可能经过的每条路径各建一个出站实例：下层是组时每个叶节点一条，叶节点本身是链时继续展开。一份配置内链式实例合计不超过 1024，超过报 EOVERFLOW。
- 下层的每个远程节点都必须能打开到本节点服务器的流，服务器是域名时还须支持域名目标。本节点 `udp-relay=true` 且使用原生 UDP（`ss` 未启用 UoT、`socks5`）时，下层的每个远程节点还必须 `udp-relay=true` 且能转发 UDP（服务器为域名时支持域名目的），否则报 EINVAL；DIRECT、REJECT 成员不受此限。VLESS XUDP、Trojan UDP 与 AnyTLS/SS/Naive 的 UoT 走流，只需要下层能承载流。

运行行为：

- 链式节点的服务器名不在本地解析：域名原样交给上一跳，由上一跳的代理服务器解析。本地只可能解析第一跳的服务器名，DNS 依赖环检查也按第一跳判断（见 1.7）。
- 宿主 socket 策略（protect、接口绑定等）只作用于第一跳的物理 socket；之后各跳不创建物理 socket。
- TCP：每跳把上一跳打开的流作为承载，在其上运行自己的 TLS/REALITY、代理网络或插件；任何一跳失败，打开以该跳的状态失败，已接纳的流按原有关闭规则排空。
- 原生 UDP：SS 原生 UDP 的数据报，以及 SOCKS5 UDP ASSOCIATE 的控制连接和数据报，都经上一跳的 UDP 能力发出，服务器与中继地址为域名时同样不在本地解析。回包来源可能是上一跳解析后的地址：SS 由 AEAD 认证，SOCKS5 的中继地址为域名时接受任意来源。各层队列上限与 association 生命周期不变。
- 下层是组时，选择在为流取得 plan 时以与路由相同的控制视图确定（load-balance 以本节点服务器作为散列目的），并在该流的生命期内固定；之后的切换只影响新流。每条路径是独立实例：复用连接的协议（AnyTLS、Naive、XHTTP、gRPC）各有自己的连接池，切换不会把新流放进旧路径的连接。
- 健康检查与单次测速经过整条链。连接记录的 `hop_ids`/`hop_count` 列出该流实际经过的下层节点（第一跳在前，组已解析为叶节点），节点信息的 `underlying_id` 给出配置的下层（节点或组 ID）。
- `SOLARIS_ENABLE_PROXY_CHAIN=OFF` 裁掉该模块：字段返回 ENOTSUP（unknown or disabled in this build），代码不链接。

### 1.5 Proxy Group 与 Rule

```ini
[Proxy Group]
Exit = select, Node, Auto, DIRECT
Auto = url-test, Node, DIRECT, url=https://www.gstatic.com/generate_204, interval=300, timeout=5000, tolerance=50
Backup = fallback, Node, DIRECT, url=https://www.gstatic.com/generate_204, interval=60
Balance = load-balance, Node, DIRECT, strategy=consistent-hashing, url=https://www.gstatic.com/generate_204

[Rule]
DOMAIN-SUFFIX,example.com,Exit
IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
RULE-SET,lan,DIRECT,no-resolve
FINAL,REJECT
```

组记录为 `名称 = 类型, 成员[, 成员...][, 参数=值...]`。至少一个成员，可引用节点或其他组（包括前向引用），拒绝无效引用、重复成员及直接/间接循环。
内置 `GLOBAL` 是手动组，成员依次为：全部 `[Proxy Group]` 组（配置顺序）、全部 `[Proxy]` 节点（配置顺序）、DIRECT 与 REJECT（已裁剪的不出现）。
它初始选择第一个成员，即第一个配置的组；没有组时为第一个节点，都没有时为 DIRECT。reload 时宿主的手动选择只要仍是成员就保留。
GLOBAL 包含所有组，因此任何组都不能把它列为成员（EINVAL）。
关闭 `SOLARIS_ENABLE_GROUP_SELECT` 或没有可用节点时不生成 GLOBAL，`global` 模式不可用。
类型和字段由组模块编译；未知与裁掉的类型返回 ENOTSUP。

| 类型 | 选择行为及字段 |
| --- | --- |
| `select` | 首次选第一个成员；之后只有宿主可手动切换。无额外字段，不安排自己的探测。 |
| `url-test` | 选择探测成功且时延最低的成员。当前成员也成功时，只有候选快**超过** `tolerance` 才切换；`tolerance` 单位毫秒（0–60000，缺省 50）。无成功结果时保留当前可用成员，否则选第一个 UNKNOWN；全部失败时保留当前。 |
| `fallback` | 选配置顺序中第一个非 FAIL 成员；全失败时用第一个配置成员。 |
| `load-balance` | 接纳时从非 FAIL 成员选择，全部失败时对全体选择。`strategy` 为 `consistent-hashing`（缺省）、`sticky-sessions` 或 `round-robin`。 |

三个自动类型都必须指定 `url`（HTTP/HTTPS，最多 2048 字节），可选 `interval`（秒，1–86400，缺省 300）和 `timeout`（毫秒，1–60000，缺省 5000）。
HTTPS 使用 prepare 的信任（系统库与宿主 PEM），校验证书链与身份；关闭 TLS 时拒绝 HTTPS。健康状态为 UNKNOWN、PASS、FAIL；UNKNOWN 是尚未检查或已失效，仍可用。
健康结果跟随宿主网络快照的 `network_revision`：宿主通过 prepare/commit 提交新快照。提交相同 `network_revision` 时保留仍存在的探测键及其时延，新修订提交时置为 UNKNOWN 并立即重探测；仅 prepare 不影响当前结果。首个候选缺省使用 `solaris_host_t.network`，有活动配置后缺省继承其网络快照。
健康服务只探测自动组可达的叶节点，通过该节点本身的 outbound 发 HEAD；相同 `(叶节点, URL)` 去重，使用这些组中最短间隔及最短超时。
提交后立即进行首轮检查，之后每次完成后按间隔加 ±10% 抖动调度；每份配置最多 4096 个去重探测，同一 engine 最多 8 个在途，待检查节点公平取得空闲名额。
手动组作为自动组的成员时，在上层 URL 取其当前叶节点的结果；非 FLOW 自动组同理。嵌套的 FLOW 组没有当前节点，在其可选叶节点中按上层 URL 取最低成功时延，否则取 UNKNOWN（若存在）或 FAIL。没有候选可用时按该组的全失败回退规则纳入可选叶节点。

`consistent-hashing` 用目的（有域名则优先用域名，否则用 IP）和端口做 rendezvous hashing，成员增删/失效只重映射相关键；`sticky-sessions` 再加入源地址（不含源端口），不保存 TTL 会话表。
`round-robin` 在每个 worker 的每个组内独立轮转，不做跨线程同步。新 TCP 流和 UDP association 固定 plan，UDP 使用首个目的；不存在流中自动重选。
通过 `SOLARIS_ENABLE_GROUP_SELECT`、`SOLARIS_ENABLE_GROUP_URL_TEST`、`SOLARIS_ENABLE_GROUP_FALLBACK`、`SOLARIS_ENABLE_GROUP_LOAD_BALANCE` 分别裁剪；`SOLARIS_ENABLE_GROUP_HEALTH=OFF` 连同三个依赖健康服务的组一起裁掉，不影响独立单次测速。

规则保持文件顺序；普通行是 `类型,匹配值,目标[,no-resolve]`，FINAL 是 `FINAL,目标`。
只要声明 Rule，就必须有唯一且位于末尾的 FINAL；不接受 MATCH 别名。

支持按模块登记并可单独裁剪的规则类型：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`（`rule_domain`），`IP-CIDR`、`IP-CIDR6`、`SRC-IP-CIDR`（`rule_cidr`），`SRC-PORT`、`DST-PORT`（`rule_port`），`NETWORK`（`rule_network`），以及 `RULE-SET`（`rule_set`）。
未知类型与本次构建裁掉的规则类型报同一条 `SOLARIS_ENOTSUP`；全部规则模块裁掉后仅含 `FINAL` 的配置仍可编译运行。
域名 matcher 使用 ASCII，按现有域名规范化处理大小写与尾点；目标可以是内置节点、自定义节点或组。
端口 matcher 接受 0–65535 单值或递增闭区间 `起点-终点`；NETWORK 接受 tcp/udp（也接受 TCP/UDP）。
`no-resolve` 只对声明需要目的 IP 的规则可用（`IP-CIDR`、`IP-CIDR6`、`RULE-SET`）；对 `SRC-IP-CIDR` 等不依赖目的 IP 的规则使用 `no-resolve` 报 `SOLARIS_EINVAL`。目的 IP 匹配最多触发一次延迟 DNS，且只使用解析结果中的首个可用数值地址。

**RULE-SET 与宿主编译资源。** 写法为 `RULE-SET,<资源名>,<目标>[,no-resolve]`。规则集内容由宿主在离线编译时通过 `solaris_config_options_t.resources` 以命名字节块提供；内核不读取文件系统或网络。
资源名为 1–127 字节合法 UTF-8 且在单次编译选项内唯一，单个资源受 `resource_limit_bytes`（缺省 4 MiB，上限 64 MiB）约束；资源总行数受 `entry_limit`、单行受 `line_limit_bytes` 约束。
资源正文采用与 Solaris Conf 一致的 UTF-8、行尾和注释规则（允许开头 BOM、空行与 `#` / `;` / `//` 注释，拒绝 `#!` 指令与控制字节）；每条有效行是不带目标的规则行：`<类型>,<匹配值>[,no-resolve]`。
资源内不允许 `FINAL` 或嵌套 `RULE-SET`。每行由对应规则模块在所属 `RULE-SET` 的规则序号下编译进共享索引或合并为单个“任一命中”的 residual matcher；行的有效 `no-resolve` 为外层与内层 `no-resolve` 的逻辑或，因此仅含域名或全部带 `no-resolve` 的规则集不会触发延迟 DNS。
资源缺失报 `SOLARIS_EINVAL`，超限报 `SOLARIS_EOVERFLOW`，资源内语法/模块错误在诊断的 `path`（`Rule[序号].资源名`）与 `line`/`column` 中携带资源名与资源内 1-based 行列号。更新规则集通过宿主提供新资源重新编译配置并走既有 `prepare → commit` 事务完成。

普通规则匹配的节点无 UDP 能力时继续下一条；FINAL 是终止动作，其所选节点无所需能力时返回 ENOTSUP，不能再隐式改走 Direct。
选路及控制状态在新连接/association 接纳时固定，已有流的生命周期不因文件格式变化而改变。

### 1.6 Listener 与 Authentication

```ini
[Authentication]
LocalUsers = alice="p,a=ss", bob="another password"

[Listener]
Web = http, 127.0.0.1, 7890, authentication=LocalUsers
Socks = socks5, ::1, 7891, udp-relay=true, authentication=LocalUsers
Public = mixed, 127.0.0.1, 7892, authentication=""
Resolver = dns, 127.0.0.1, 1053
Tun0 = tun, stack=lwip, inet4=198.19.0.1/16, inet6=fd00::1/64, mtu=9000, dns-hijack="198.19.0.2:53, [fd00::2]:53"
```

套接字监听 `名称 = 类型, 数字地址, 端口[, 参数=值...]` 的端口仅 1–65535，地址不经过 DNS；IPv6 地址不加方括号、不带 scope。
自有包源的 `tun` 监听写作 `名称 = tun[, 参数=值...]`，没有地址/端口位置参数，不接受 socket bind override。`mtu` 缺省 9000；由宿主将实际 VPN 接口配置为监听使用的同一值。
重名、相同端点或同地址族同端口的通配地址重叠均拒绝。宿主需要临时端口时，在 prepare 中按已有 listener ID 显式覆盖端口为 0。
类型是模块注册名；未知或已裁掉的类型报同一条 `SOLARIS_ENOTSUP`（unknown or disabled in this build）。

| 类型 | 参数与传输 |
| --- | --- |
| `http` | TCP；可选 `authentication`；不支持 `udp-relay` |
| `socks5`、`mixed` | TCP；可选 `authentication` 和 `udp-relay`，后者缺省 true（每条 SOCKS5 UDP 控制连接自有 UDP socket） |
| `dns` | TCP/UDP 同端口；不接受监听参数，使用第 1.7 节的 `[DNS]` resolver 配置（必须启用） |
| `tun` | 不分配 socket slot；按 listener ID 接受宿主提供的 FD 或 packet I/O。`sniff=true` 可启用嗅探，端口、timeout、prefix、排除与 override 字段由嗅探组件编译；见 [TUN](TUN.md#嗅探) |
| `tproxy` | Linux 透明 TCP；`udp-relay=true` 启用同端口透明 UDP（缺省 false）；支持与 TUN 相同的 `sniff*` 参数，无认证 |

HTTP/SOCKS5/mixed 的 `authentication` 缺省继承 General；显式 `""` 禁用认证；非空 profile 替换继承集合。
`SOLARIS_ENABLE_PROXY_INBOUND` 一起裁剪 `http`、`socks5`、`mixed`；`SOLARIS_ENABLE_DNS_LISTENER` 独立裁剪 `dns`，不影响内部解析、TUN DNS 劫持或 DNS 上游传输。`SOLARIS_ENABLE_TUN=OFF` 裁剪 `tun` 与两种栈。

Authentication 每个 profile 是逗号分隔的 `用户名=密码` 列表，至少一个用户；用户名与密码各为 1–255 字节。
同一集合内的重复用户名拒绝。用户名中的等号、逗号可以整体引用；冒号是普通字符，不用于切分凭据。
即使 profile 暂未被监听引用，其内容也进行完整校验。

#### Linux TPROXY

```ini
[Listener]
Tp4 = tproxy, 0.0.0.0, 7893, udp-relay=true
Tp6 = tproxy, ::, 7893, udp-relay=true
```

地址必须为数字且不带 scope，IPv6 不加方括号。IPv6 socket 为 `V6ONLY`；双栈须分别声明 IPv4/IPv6 监听，可以共用端口。`SOLARIS_ENABLE_TPROXY=OFF` 裁剪整个模块；非 Linux（含 Android）保留描述符，但编译该监听时返回 `SOLARIS_ENOTSUP`。修改 `udp-relay` 会改变物理传输组合，同端口的不兼容切换须先停止旧监听再启动。

TCP 使用已接纳 socket 的本地端点，UDP 从 `recvmsg` 控制消息取得原始目的地址和端口。两者共用异步路由、Fake-IP 恢复及 [TUN 嗅探参数](TUN.md#嗅探)（缺省关闭；UDP 只嗅探 association 首包）。同一入站实例及同一客户端源 IP/端口的 UDP 报文共用出站 plan，支持多个目的。只转发能归到原请求的 UDP 回复；源使用客户端原先访问的 IP 和端口，包括合成 Fake-IP。每实例最多 512 条 TCP 流、512 个 UDP association，每 association 最多 64 个目的映射，UDP 空闲超时 60 秒；透明回复 socket 按客户端和原始目的缓存，每实例最多 256 个，LRU 淘汰，association 结束时回收。

**宿主职责。** Linux 须支持 TPROXY（下例使用 `nft_tproxy`）和两族策略路由。Solaris 不修改 nftables/iptables、策略路由、转发、DNS 或进程权限。宿主需为进程提供设 `IP_TRANSPARENT`/`IPV6_TRANSPARENT` 的 `CAP_NET_ADMIN` 或 `CAP_NET_RAW`；配置 nftables 与策略路由需要宿主侧 `CAP_NET_ADMIN`。监听端口是保留的重定向端口，不接纳目的端口等于该监听端口的流量。仅捕获可信客户端入口，防火墙应阻止其他来源直接访问监听端口；不应拦截宿主管理流量。启用 Fake-IP 时客户端须使用该 engine 的 DNS 服务，并把合成地址送进同一捕获路径。

下面使用 Linux 网关的 `lan0`、监听端口 `7893`、捕获 mark `0x1`、绕过 mark `0x2`；表 `100`、规则优先级及 marks 须按宿主既有规则选择，不可冲突。仅 TCP 时把协议集合改为 `tcp`。

```sh
ip -4 route add local 0.0.0.0/0 dev lo table 100
ip -6 route add local ::/0 dev lo table 100
ip -4 rule add pref 100 fwmark 0x1 lookup 100
ip -6 rule add pref 100 fwmark 0x1 lookup 100
nft -f - <<'NFT'
table inet solaris_tp {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        meta mark 0x2 return
        fib daddr type local return
        iifname "lan0" meta l4proto { tcp, udp } th dport != 7893 tproxy to :7893 meta mark set 0x1 accept
    }
}
NFT
```

该例仅捕获 LAN 入口，不自动捕获本机发起的连接。若宿主也在 OUTPUT 中标记流量回送 `lo`，须让 `0x2` 在任何捕获/重标记之前绕过，并排除发回客户端的报文。通过 `solaris_network_snapshot_t` 的 `solaris_socket_policy_t.start` 在 TCP connect 或 UDP 首次发送前，对借用的 core-owned dup fd 执行 `setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark))`（`mark` 为 `uint32_t`，值为 `0x2`）；成功时 `solaris_socket_policy_complete(token, SOLARIS_OK)` 后返回 `SOLARIS_OK`，失败直接返回错误（例如 `SOLARIS_EACCESS`），不要关闭 fd。按 SDK 合约提供配对的 `cancel`；同步完成的实现没有待取消的宿主工作。`SO_MARK` 需要 `CAP_NET_ADMIN`（Linux 5.17 起也可用 `CAP_NET_RAW`）。停止/卸载监听时由宿主移除本例的 nft 表、两条 `ip rule` 及表 `100` 的对应路由。

### 1.7 DNS、DNS Policy 与 Host

```ini
[Listener]
Resolver = dns, 127.0.0.1, 1053

[DNS]
enabled = true
use-system-hosts = false
upstream = udp://127.0.0.1:5353, tcp://[::1]:5353
proxy-upstream = 127.0.0.2
failover-rcodes = refused
ipv6 = true
ipv6-wait-ms = 100

[DNS Policy]
DOMAIN-SUFFIX,corp.example,tcp://10.0.0.53?egress=Office,udp://10.0.0.54
DOMAIN,api.example,udp://127.0.0.1:5354

[Host]
api.example = 127.0.0.2, ::1
alias.example = api.example
```

`SOLARIS_ENABLE_DNS=OFF` 整体裁剪 DNS 服务、各上游传输、`dns` 监听、TUN DNS 劫持及 Fake-IP。此时 `[DNS]`、`[DNS Policy]`、`[Host]`、`dns-hijack` 和 Fake-IP checkpoint 导出返回 `SOLARIS_ENOTSUP`；不使用这些能力的配置（包括普通 TUN）仍可运行。宿主网络快照若要求 strict DNS 或提供系统 DNS 上游、hosts，也会返回 `SOLARIS_ENOTSUP`，不会静默回退。

启用时必须显式设置 upstream，不内置公网 DNS。只有按下面的继承表留空的角色使用系统 resolver：宿主快照列出的系统 DNS 服务器，
没有这些服务器且未要求 strict DNS 时为系统查询；strict DNS 下没有系统 DNS 服务器时 prepare 返回 ENOTSUP。
`enabled=false` 且宿主未要求 strict DNS 时，运行时可以使用系统 resolver；strict DNS 要求宿主提供网络快照、保护回调与有效上游。
启用 DNS 且保留 `use-system-hosts=true` 时，prepare 要求显式宿主网络快照；没有该快照可设置 `use-system-hosts=false`。
DNS 服务跟随已提交的宿主网络快照：commit 不同 `network_revision` 时改用新快照的系统 DNS 服务器、hosts 与 socket 策略，清空缓存、关闭旧网络的上游连接，
在途查询返回 ENETWORK_CHANGED 且答复不入缓存；修订号不变时保留缓存与连接，仅 prepare 不影响运行中的服务。

| 字段 | 支持范围/缺省 |
| --- | --- |
| `enabled` / `ipv6` | false / false |
| `use-hosts` / `use-system-hosts` | true / true；系统 hosts 来自宿主快照 |
| `ipv6-wait-ms` | 100 毫秒，0–10000 |
| `upstream` | 客户端查询的上游列表，也是其他角色省略时的来源（见下方继承表）。每份列表 1–16 个上游 URI |
| `route-upstream` | 目的 IP 路由规则触发域名解析时使用的列表。省略时使用 upstream。Direct 可复用本次路由选中的数值地址 |
| `direct-upstream` / `proxy-upstream` / `bootstrap-upstream` | Direct 目的、代理服务器、bootstrap 角色的独立列表；省略时见下方继承表，不添加其他服务器 |
| `failover-rcodes` | SERVFAIL 总是失败答复。可再列出 `refused`、`notimp`，使其也算失败答复（`servfail` 也可写，与缺省相同；不重复） |
| `mode` | `normal`（缺省）或 `fake-ip`。fake-ip 要求 `enabled=true` 且至少声明一个地址池 |
| `fake-ip-range` / `fake-ip6-range` | Fake-IP 的 IPv4（前缀 8–30）/ IPv6（前缀 64–126）CIDR，缺省不启用该地址族。分配范围为 CIDR 去掉首地址（IPv4 另去掉末地址），每族最多 2^32−1 个、两族合计最多 65536 个活动映射 |
| `fake-ip-filter` | 不使用 Fake-IP 的名称列表，最多 1024 项：`名称` 只匹配该名称，`+.名称` 匹配该名称及其子域；规范化同 DNS Policy |
| `fake-ip-ttl` | 合成答复的 TTL，秒，1–3600，缺省 1 |
| `cache-algorithm` | 缺省或 lru |
| `cache-size` | 缺省/0 使用现有 4096 项上限，也可显式 4096；其他值暂不支持 |

**角色继承。** 写出的角色列表按原样使用。省略的角色按下表取得列表，其中“直连上游”指未写 `egress` 或 `egress=DIRECT` 的上游：

| 省略的角色 | `upstream` 全部直连 | `upstream` 含经节点/组出口的上游 |
| --- | --- | --- |
| `route-upstream` | upstream | upstream |
| `direct-upstream` | upstream | upstream 中的直连上游；没有则用系统 resolver |
| `proxy-upstream`、`bootstrap-upstream` | upstream | 写出的 direct-upstream 中的直连上游；没有则取 upstream 中的直连上游；仍没有则用系统 resolver |

代理服务器与 bootstrap 解析、以及 Direct 目的解析须在不经代理时可用，所以省略的这三个角色从不继承经代理出口的上游：
把 upstream 改为经代理的 DoH/DoT 时，节点自身服务器名的解析不会再依赖该代理，不形成解析环；客户端查询与路由解析照常经代理。

**上游 URI。** 写法为 `[scheme://]地址[:端口][?参数]`，列表在引号外的逗号处分隔。
地址必须是数字 IPv4 或带方括号的 IPv6，不带 scope；主机名返回 ENOTSUP（上游主机名的 bootstrap 解析尚未实现），不经过 DNS 或系统查询。

| scheme | 缺省端口 | 可用参数 |
| --- | --- | --- |
| 省略、`udp://` | 53 | 无。`egress` 只能是 DIRECT |
| `tcp://` | 53 | `egress` |
| `tls://` | 853 | `server-name`、`egress` |
| `https://` | 443 | 路径（缺省 `/dns-query`，可打印 ASCII，最多 1024 字节）、`server-name`、`method`（`post` 缺省或 `get`）、`egress` |

参数写成 `键=值`，以 `&` 分隔，键不能重复，未知或不适用于该 scheme 的键返回 ENOTSUP。不接受 userinfo、片段 `#`、百分号编码和路径（`https://` 除外）。
省略 `egress` 时，DNS transport 使用宿主网络策略保护的物理 socket，不依赖内置 DIRECT 出站。
显式填写 `egress=DIRECT` 也走物理 socket，但要求启用内置 DIRECT；填写 `[Proxy]` 节点或 `[Proxy Group]`/GLOBAL 组名时，DNS 连接经该出站建立。
名称必须已定义，不能是 REJECT，不能含 `&`。经组出口时，按当前控制视图递归选到叶节点；FLOW 组以上游地址和端口为目的 key。

**多个上游。** 一份列表的全部上游同时查询，第一个答复胜出，其余查询随即取消（迟到的答复被丢弃）。NOERROR、NXDOMAIN 与 NODATA 都是答复；
传输失败（含连接、出口、协议校验错误与超时）、SERVFAIL 和 `failover-rcodes` 列出的 RCODE 是失败，失败在还有上游未返回时不会胜出。
全部失败时，若收到过失败答复则返回最后收到的一个，否则返回最后的传输错误。所有上游共用同一查询期限（缺省 5 秒）。
取消、关闭、访问拒绝与网络代际变化是终止错误，任一上游遇到即结束整个查询。

**Fake-IP。** 只有客户端查询角色（DNS 监听或 TUN 的 UDP/TCP DNS 劫持）的 IN A/AAAA 查询会得到合成地址；路由目的、Direct、代理服务器与 bootstrap 角色使用真实地址。设置 `use-hosts=false` 可仅对客户端 wire 查询忽略 `[Host]`，同时保留出站拨号时的 `[Host]` 地址解析。
Host 命中、`fake-ip-filter` 命中及其他类型（含 HTTPS/SVCB）照常解析。查询地址族没有地址池时返回无答案的 NOERROR，不向上游补查真实地址；
地址池耗尽返回 SERVFAIL。合成答复不设 AA/AD、不进入 DNS 缓存，每次答复都把该地址的可见期延长到本次 TTL 结束。
地址池范围不得与配置中的 DNS 上游、监听、Host 地址或数字节点服务器地址重叠，编译时报 EINVAL。

TUN、TPROXY 或 HTTP/SOCKS5/mixed 入站连接或发送到地址池内的数字地址时，路由前先在 worker 0 的地址池按地址恢复域名：
规则按该域名匹配（IP 规则仍可触发一次真实解析），出站拨号使用域名而非合成地址。TCP 流在整个生命周期持有该映射的租约；
UDP association 的每个目的映射各自持有租约，回复报文的来源报告为客户端发送时使用的合成地址与端口。
地址落在池内但没有映射，或已过最后一次可见 TTL 且没有任何租约时，以 EACCESS 拒绝（即使地址仍处于复用隔离期）；不会把合成地址当作真实目的拨出。
共享 lane 的出站（如 Direct UDP）上，若两个映射解析到同一个真实 IP:port，后出现的映射在首次发送前改用独立 lane，回复不会被归到错误的合成地址；lane 资源不足时该报文明确失败。

地址池属于 engine，在第一次启用 Fake-IP 的 prepare 私下创建（可导入宿主提供的 clean 检查点，或 engine 自己的检查点文件），commit 后才固定数值范围；之后 prepare 不同范围返回 ENOTSUP，需要新 engine。

**检查点路径。** engine 选项 `fakeip_checkpoint_path` 缺省为 NULL，地址池的持久化由宿主通过导出/导入接口完成。设置为文件路径后由 engine 自己保存：
创建地址池时（宿主未提供检查点、也未声明 fresh）在后台读取并导入该文件；文件缺失、损坏或与当前 `fake-ip-range`/`fake-ip6-range` 不匹配时从空池开始并记一条 `SOLARIS_LOG_FAKEIP_CHECKPOINT` 日志，配置永不因此失败；修改地址池范围后旧文件即视为不匹配。
运行中新映射出现后约 2 秒、以及 engine stop/destroy 时，以“临时文件 → fsync → rename”原子覆盖该文件，写盘经 libuv 线程池完成，不阻塞任何 worker；stop 在最终写入完成后才完成。
该模式不要求宿主的 dirty/fresh 声明，代价是尽力而为：进程崩溃会丢失最后一次写入后约 2 秒内的新映射。细节见 [SDK](SDK.md)。
reload（包括关闭 Fake-IP 或修改 filter/TTL）不删除、不改绑已有映射，旧映射仍可恢复；同一 engine 的 stop/start 保留映射、可见期与隔离期，新分配从上次位置继续，不从池头重新分配。
映射的地址在没有租约、最后一次可见期结束且再经过 60 秒隔离期后才可能复用给其他名称。宿主须在 prepare 选项中提供持久化声明，见 [SDK](SDK.md)。

**加密上游。** 连接地址仍是数字 IP；`server-name` 是 TLS 身份（SNI 与证书校验名），可为 DNS 名称或不带方括号的 IP 字面量，缺省为该数字地址本身。
证书链与身份按 prepare 的信任验证（系统库与宿主 PEM，见 [SDK 的 TLS 信任](SDK.md#代理配置的准备与提交)）：每次 prepare 创建一个共享、不可变的 trust 对象；只用 PEM 而配置了加密上游却没有 PEM 时 prepare 返回 EINVAL；没有关闭校验的开关。
`tls://` 是 DNS-over-TLS（RFC 7858）：TLS 1.2 及以上，提供 ALPN `dot` 但不要求对方选择（对方选了其他协议则该连接失败），使用两字节长度帧并以连接内唯一的 ID 流水发送，回交时恢复原 ID。
`https://` 是 DNS-over-HTTPS（RFC 8484），只用 HTTP/2：ALPN `h2` 与 TLS 1.2 的 ECDHE+AEAD 套件，不支持 HTTP/1.1。缺省 POST `application/dns-message`，`method=get` 改用 `?dns=` 的无填充 base64url；
上游看到的 DNS ID 为 0，回交时恢复。`:authority` 为 `server-name`（非 443 端口时带端口）。只接受最终 200、无参数的 `application/dns-message`、与 content-length 一致且完整匹配的 DNS 答复，
1xx 跳过（101 失败），3xx 视为失败且不跟随，拒绝 server push、trailer 与内容编码；`Age` 严格解析后从答复 TTL 中扣除（负答复的 SOA 先取 TTL 与 MINIMUM 的较小值）。
GOAWAY 只在新连接上按原期限重试一次被证明未处理的流；RST_STREAM 与连接中断只结束受影响的查询。
任何失败都不会降级为明文、HTTP/1.1 或改用其他地址，只算该上游失败，按上面的多上游规则处理。TC 置位的答复视为传输错误。
同一池键（传输、上游端点、`server-name`、HTTPS 路径、trust 对象、出口及其实际叶节点、resolver/network revision）的查询复用连接，每条连接最多 16 个流水查询或并发流，空闲 30 秒关闭，建连与握手最长 5 秒且不超过等待查询的期限；
任一键值变化后，新查询建立新连接，旧连接只为已经发出的旧查询排空，空闲后由服务关闭；网络代际变化与 engine 停止关闭全部连接。取消或超时的查询不打断同连接上的其他查询。
每种 scheme 是一个独立的 DNS 传输模块（`udp`、`tcp`、`tls`、`https`，选项 `SOLARIS_ENABLE_DNS_UDP/TCP/DOT/DOH`，后两者在关闭 TLS 时随之关闭）。
模块在 [modules/builtin.json](../../modules/builtin.json) 以 `dns_transport` 描述符登记：scheme、缺省端口、能力（可走出口、TLS 身份、HTTP 路径/方法）、可选的编译期补全，以及创建客户端、查询、取消、关闭。
上面的 URI 解析与 DNS 服务只使用这一描述符，不按 scheme 分支；裁掉的模块使对应 scheme 返回 ENOTSUP，`dns_doh` 关闭时不下载、不链接 nghttp2；没有 `udp` 模块时宿主网络快照里的系统 DNS 服务器不可用。

**DNS Policy。** 每行为 `DOMAIN,名称,上游[,上游...]` 或 `DOMAIN-SUFFIX,后缀,上游[,上游...]`，上游 1–16 个，语法同上。
名称与匹配和 `[Rule]` 的 DOMAIN/DOMAIN-SUFFIX 完全相同（共享同一域名组件）：ASCII `[A-Za-z0-9_-]` label、折叠大小写、去除一个尾点（SUFFIX 另去除一个前导点）、总长不超过 255，不支持通配与非 ASCII。
DOMAIN 只匹配该名称；DOMAIN-SUFFIX 匹配该名称及其按 label 对齐的子域。规则按文件顺序匹配，第一条命中生效，最多 1024 条；
规范化后类型与名称相同的重复规则报 EINVAL。声明本段要求 `[DNS]` 中 `enabled=true`。
策略只作用于客户端查询、路由目的和 Direct 目的三个角色，匹配名称是 Host 别名改写后真正发往上游的查询名；未命中时使用该角色的列表。
代理服务器与 bootstrap 角色始终只使用各自的列表，不受策略影响。缓存按命中的策略与上游列表分别保存，不在不同列表间复用答案。

**出口与依赖环。** 节点自身的服务器域名用代理服务器角色（`proxy-upstream`，省略时见上方继承表）解析。链式节点（`underlying-proxy`）不解析自己的服务器名，判断时取其第一跳：只有第一跳（含经组可能选到的第一跳）的服务器地址是域名，经该节点的出口才依赖代理服务器角色。
若某个上游的出口展开后包含以域名作为服务器地址的节点，它依赖代理服务器角色。继承得到的代理服务器与 bootstrap 列表只含直连上游，不会出现这种依赖；
显式写出的 `proxy-upstream` 或 `bootstrap-upstream` 含这样的上游时编译报 EINVAL，指出该上游位置，并提示改用直连或数字服务器节点出口。
于是依赖关系只能由客户端/路由/Direct 角色单向指向代理服务器角色，后者只能使用 DIRECT 或数字服务器节点作为出口，不存在静态环。
运行时再按查询角色检查：代理服务器与 bootstrap 角色的查询若在出口选到域名服务器节点（例如组切换后的成员），该上游以 EDEADLOCK 失败，其余上游照常，不发起递归解析；
请求的绝对期限贯穿出口连接、节点建连及其内部解析，重试不延长期限。网络代际变化仍按终止错误结束请求，不当作普通失败继续选路。

示例中的 `Resolver` 监听类型为 `dns`，在 IPv4 回环端口 1053 提供 UDP 和 TCP，并使用端口 5353 的独立上游。`[DNS]` 不声明监听；若不提供 DNS 监听，可省略 `[Listener]` 中的 `dns` 条目，内部解析仍可使用。使用监听 ID 在 prepare 时覆盖为端口 0，两个传输会绑定同一临时端口。prepared 与 active 的监听快照均报告真实端点。DNS 监听使用客户端查询角色的 `upstream`，并遵循 `use-hosts`。

prepare 成对绑定两个 socket，commit 发布后接纳查询。任一绑定失败会回收候选的两个端点，旧配置继续服务。编译检查明确的上游自引用，prepare 再按宿主覆盖后的实际端点检查，通配监听会核对同端口的本机接口地址。同端点的 DNS 配置热更新复用物理监听。原有 TCP 连接和在途 UDP 请求沿用接纳时的配置，新连接和新数据报使用已发布的配置。`stop` 会关闭接纳并排空连接、查询回调与发送。

UDP 普通回复上限为 512 字节。带 EDNS 的回复受客户端通告值和 1232 字节服务上限约束，超出时设置 TC，客户端可用 TCP 获取完整答复。两跳分别协商 EDNS 大小。TCP 使用两字节长度前缀，允许分片、合并帧和按查询 ID 匹配的乱序回复。上游失败返回 SERVFAIL，格式无效的 UDP 查询丢弃，格式无效的 TCP 帧关闭对应连接。如果修改 OPT 会破坏未知记录中的压缩偏移，也返回 SERVFAIL。

每个监听代际最多 128 条 TCP 连接、256 个在途查询或回复，每条 TCP 连接最多 16 个流水请求。输入和回复的缓冲另受 8 MiB 上限及 engine 总预算约束。查询与未完成的 TCP 帧使用 5 秒期限，TCP 空闲 30 秒后回收。

Host 单值可以是数值地址或域名别名；多个值必须全部是无 scope 的数值地址，IPv4-mapped IPv6 会归一为 IPv4，地址顺序与重复项保留。
Host 名称为 ASCII，折叠大小写、去除一个尾点；每个 label 最多 63 字节，完整名称最多 253 字节。
从右向左逐 label 匹配时先精确分支，再整 label 的 `*`，再前导 `.`（一个或更多 label）；`+.` 同时声明基础名称和后缀。
不支持部分 label 通配、非 ASCII 或自动 IDNA。规范化后的重复模式（含 +. 展开重叠）与别名环拒绝。
配置命中后不会因为地址族或别名结果缺失再落到系统 hosts；配置未命中才查询宿主系统层。内置 localhost 为 127.0.0.1，可由配置覆盖。
别名在所属层内解析；外部终止别名保留为后续查询目标，编译时不联网。每项最多 16 个地址、别名最多 32 跳，配置与默认 hosts 合计最多 4096 项。
Fake-IP 检查点由宿主通过 [SDK](SDK.md) 导入与导出，不由配置文件指定存储路径。上游主机名的 bootstrap 解析及系统 VPN/TUN 自动配置不在当前原生配置范围。

### 1.8 输入预算

通过 `solaris_config_options_init` 获取默认值；调用方填 0 使用默认。所有 AST、解码字符串、image 与诊断分配共享内存预算。

| 选项 | 缺省 | 可设置上限 |
| --- | --- | --- |
| input_limit_bytes | 1 MiB | 64 MiB |
| memory_limit_bytes | 16 MiB | 由宿主指定 |
| string_limit_bytes | 64 KiB | 64 MiB；单 token 的引用内容解码前字节数，协议字段另有较低上限 |
| line_limit_bytes | 64 KiB | 64 MiB；不含 LF/CRLF |
| node_limit | 65536 | 1048576；AST 节点总数 |
| entry_limit | 16384 | 1048576；非空、非注释的段/声明行数，同时限制单个规则集资源的有效行数 |
| diagnostic_limit | 64 | 1024 |
| resource_limit_bytes | 4 MiB | 64 MiB；单个宿主命名编译资源（`resources`）的字节上限 |

首版没有递归语法、include 或 YAML alias；策略组嵌套是经过离线环检测的名称引用，不增加文本递归语法。
source_name 上限 511 字节，base_directory 上限 4095 字节；`resources` 最多 1024 项，每项名称 1–127 字节唯一 UTF-8，字节切片只在编译调用期间借用；选项元数据无效时返回 EINVAL。

## 2. 配置流水线与宿主切换

`Solaris Conf → lexer/parser 与源位置 AST → 名称/引用/记录校验 + 模块 compile → owned image（含编译好的节点配置）→ prepare → commit → retire`

`src/config/conf/` 直接构建源位置 AST，只认语法，不包含协议名。`src/config/image/` 生成规则、组、监听等 owned 模型；
出站节点只做所有协议共有的部分：按协议词在生成的描述符数组里查找模块、检查位置参数个数、处理 `name`/`type`/`udp-relay`/`network`，
其余字段以带源位置的字符串交给该模块的 compile。模块 compile 是字段、默认值、范围和跨字段规则的唯一来源，
通过诊断接收器报告任意多条错误，image 编译器把它们换算为带路径与行列号的 NORMALIZE 诊断。每个节点只在这里编译一次。
入站同样按类型查找静态描述符，只离线编译一次。通用编译器仅处理监听名称、类型、地址和端口；其余参数和跨段校验由模块通过窄编译上下文完成。

image 用自己的预算持有每个节点编译好的模块配置，以及配置需要的宿主输入标记（例如 TLS 信任）；释放 image 时由模块清零密钥。
prepare 不重新编译节点，也不把证书注入节点配置：若有节点需要信任，就检查是否有可用信任（系统库或宿主 PEM），并为这次 prepare 创建一个
不可变、各节点共享的 TLS 信任对象，再由各 owner 用 image 中的配置创建实例。缺少可用信任是唯一留到 prepare 的节点相关错误，
其余节点配置错误都在离线编译时带行列号报出。同一 image 可被多次 prepare，模块配置保持不可变。

没有先生成 YAML 的过程。运行时不读取文本 AST，也不依赖第三方 schema；未来类型化构建 API 必须复用同一语义校验。
当前 C SDK 通过 `solaris_config_compile_bytes/file` 使用这一编译器，函数名保留但输入格式已切换，旧 YAML 不再接受。

字节入口不访问网络、文件、证书、监听或设备；文件入口只读取显式指定的一份有界文件。source/base_directory 在返回前复制，
base_directory 仅作为来源元数据保留，当前字段不加载外部资源。image 与 diagnostics 有独立 retain/release；释放 AST 不影响输出。
错误文本不回显凭据，公开配置快照不含密码，内存回收清零编译 arena。

旧 YAML parser、libyaml 私有 shim 和构建依赖已移除；M2 的参考程序、Go locks、176 个差分样本与原依赖信息保存在
[历史测试目录](../../tests/archive/yaml/README.md)，不进入默认构建、CI、安装或 fuzz。历史通过记录不改写为原生配置证据。
原生格式失败后不会回退旧格式；本次不提供格式转换器或导入适配器。

宿主的监听覆盖继续报告 configured/requested/actual；配置更新继续复用现有资源所有权、取消屏障和旧流保活机制。

## 3. 路由、策略和 DNS

路由在离线配置编译期把各规则模块编译出的选择器合并进核心拥有的静态索引（开放寻址域名哈希表、目的/源前缀 trie、按规则序号排序并剪枝的 residual 列表），构成不可变 `solaris_route_table_t` 随配置 image 一起交付。索引优化严格保持语义等价：最早规则获胜、一次延迟 DNS、`no-resolve`、UDP 能力过滤、规则集顺序与规范化行为均与顺序线性参考实现一致，详细契约见 [架构规范](ARCHITECTURE.md#4-模块接口)。

metadata 区分原始目的地址、域名、嗅探域名、解析结果、Fake-IP 关系与实际目标，包含网络类型、入站身份和可选进程/UID。修改 metadata 的阶段与效果必须可追踪。

策略组与节点共享 outbound 目标空间。选择视图由控制 owner 原子发布，健康探测与选择分别快照化，FLOW 仅在接纳时消费 worker 内序号。规则和策略组更新不隐式断开旧连接。UDP 的选路固定在 association 层，见 [UDP/NAT](UDP_NAT.md)。

DNS 是 TUN 与路由共用服务，覆盖报文解析、UDP/TCP 上游、hosts/cache、policy、DoH/DoT、Fake-IP、fallback 和独立的代理服务器域名解析路径；DoQ/HTTP3 随 QUIC 后端交付。

系统 DNS 更新按解析器代际失效相关缓存，不清除仍被关联使用的 Fake-IP 租约。上游 DNS、代理服务器解析与经代理拨号要检测依赖环，并应用宿主网络策略。

资源调度、内容编译和获取分层。下载候选内容，校验后原子发布，失败保留已生效快照；HTTP(S)/文件及宿主资源接口按实际需求接入。
原生节点/规则资源有独立格式与版本；第三方资源格式只在明确需要时提供外围适配器，不以其格式清单约束核心模型。

## 4. 宿主 API 能力

普通 C 函数与 opaque handle 构成公开 SDK。以下为目标能力分组；已实现的导出和生命周期约定以 [SDK](SDK.md) 为准：

| 分组 | 操作 |
| --- | --- |
| 生命周期 | 创建、准备/应用配置、启动、停止、销毁、状态 |
| 配置 | 字节/文件输入、校验诊断、有效配置与宿主覆盖报告 |
| 控制 | 切换 rule/global/direct、枚举策略组、选择节点 |
| 健康检查 | 可取消测速、组健康检查、结果与历史 |
| Provider | 枚举、刷新、进度、错误和当前快照 |
| 观测 | uint64 上下行字节、速率、内存、连接快照、日志和运行时事件（监听失败、健康选择变化） |
| 连接 | 按 ID 或全部关闭，定义 TCP 与 UDP association 的边界 |
| 平台 | TUN 接入、socket protect、网络/DNS 变化、可选 UID/进程信息 |
| 资源 | 预算、内存压力回收（`solaris_engine_trim_memory`）、宿主资源读取与信任材料 |
| 构建内容 | 列出本构建启用的可裁剪模块与可用的配置词 |

SDK 不沿用 packed traffic 或进程全局 last-error。错误必须能关联到 engine/operation，查询结果使用受控生命周期的快照，跨库分配通过库的释放函数回收。JSON 可以作为绑定的便利输出，不成为所有调用的唯一编码。

## 5. 生命周期与所有权

1. 宿主创建 engine，提供回调、目录、worker 数与预算等运行选项。
2. 编译配置并查看诊断，准备资源与平台变更计划。
3. 宿主建立系统 VPN/TUN；按配置计划完成库激活。
4. 控制操作进入 owner 命令队列，通过 operation ID 返回结果。
5. 停止 packet admission，停止 engine 并等待异步任务与回调屏障，再释放宿主 TUN/回调上下文。
6. destroy 回收 engine 和线程，不允许在会等待自身的内核回调线程执行阻塞销毁。

输入在 API 返回前复制，或通过独立 owned-handle 接口明确转移所有权；借用输出只在约定回调范围有效。成功接纳的异步操作只有一次最终结果，取消不能让迟到回调访问已释放对象。

TUN fd 的原始句柄由宿主拥有；已有 FD 接入由库复制并只关闭副本，具体约定见 [TUN](TUN.md)。若另设所有权转移接口，须说明成功与失败时谁关闭。protect 完成前不得 connect/首次发送，取消与迟到完成要防止 fd 已关闭复用后被错误保护。

packet callback 与控制事件独立管理线程和容量；库回调不假定宿主 UI 线程，也不允许慢 UI 造成无界内存积压。core 自身发生的变化（监听或包源失败、健康检查改变选择）同样经控制 owner 上的事件回调通知，按对象合并而不排队，并可从控制快照轮询。

### 内存压力

宿主把平台内存压力信号转成 `solaris_engine_trim_memory(engine, level, ...)`。它在任何线程调用都只排队，由各 I/O worker 在自己的循环中回收各自持有的内存，不打断在途流量；typed callback 报告丢弃的缓存记录数与被要求关闭的空闲连接数。

| 级别 | 释放 |
| --- | --- |
| `SOLARIS_MEMORY_MODERATE` | 只丢弃已不可用的数据：超过 serve-stale 窗口的 DNS 答复、过期的 TLS 会话票据、TTL 与隔离期都已结束的 Fake-IP 映射；没有性能代价 |
| `SOLARIS_MEMORY_CRITICAL` | 另外清空 DNS 答复缓存与 TLS 会话缓存，并关闭所有空闲的池化上游连接（AnyTLS/Naive 会话、XHTTP/gRPC 的 HTTP/2 连接、DNS 上游连接）；之后重新解析与握手 |

两级都不关闭承载流量的连接、不中断在途查询、不回收仍可能被客户端使用的 Fake-IP 映射。
建议映射：Android `onTrimMemory` 的 `RUNNING_MODERATE`/`RUNNING_LOW`/`UI_HIDDEN`/`BACKGROUND` → MODERATE，`RUNNING_CRITICAL`/`MODERATE`/`COMPLETE` 与 `onLowMemory` → CRITICAL；
iOS/macOS dispatch 内存压力源 `.warning` → MODERATE、`.critical` 与 UIKit 内存警告 → CRITICAL（Network Extension 只有 dispatch 压力源）。平台回调到 C 调用的薄层属于宿主，详见 [SDK](SDK.md#内存压力)。

## 6. 事务式配置更新

采用 `prepare → commit → retire`；简单宿主可用一次 apply 操作完成 prepare 与 commit，需要提交前检查候选时再分两步。候选配置和可准备资源校验失败时保持原运行状态；提交后新连接/association 使用新快照，旧对象持有原快照直到结束。

主配置、Provider 与选择状态各有自己的 revision；Provider 刷新不重启整个 TUN。端口重绑定、TUN 参数和系统路由等资源单独形成变更计划，报告可在线应用或需要宿主重建，不承诺所有字段都无损切换。

## 7. 平台边界

| 平台 | 宿主拥有 | 库提供 |
| --- | --- | --- |
| Android | VpnService、VPN 权限、系统 TUN、protect、网络与 UID 信息，以及 JNI/AAR 等绑定与打包 | `libsolaris.so`、C SDK |
| iOS/macOS | Network Extension、NEPacketTunnelFlow、VPN 生命周期，以及 Swift/ObjC 包装与 XCFramework 打包 | C 库与头文件、packet callback 或 utun FD |
| Windows | Wintun、路由、DNS、物理接口与权限 | `solaris.dll`、header/import library、packet callback |
| Linux | 系统 TUN、路由策略与权限 | 共享/静态库、fd 或 packet callback |
| OpenHarmony | VPN Extension、TUN、保护与宿主事件循环，以及 N-API 等绑定 | `libsolaris.so`、C SDK |

平台接入的薄层（语言绑定、打包、系统 VPN 服务）由宿主实现，Solaris 的边界是 C ABI。证书信任、网络变化、进程查询和资源路径是明确的平台能力；不能假定所有平台共享同一系统证书路径或进程 API。实际平台能力与构建产物分别验证。

早期 mihomo/libclash 调查保存在 [历史总体草案](../archive/2026-11-03/MIHOMO_LIBRARY_DESIGN.md)，作为技术资料，不定义 Solaris 原生配置或当前完成条件。

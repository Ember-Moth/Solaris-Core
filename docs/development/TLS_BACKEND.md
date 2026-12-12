# TLS 后端与补丁边界

更新日期：2026-12-11。本文描述已实现的私有 TLS 库、共享出站 ClientHello 及其调用约束；生产出站/配置接入仍由对应协议模块完成。

## 固定基线与构建

统一使用 BoringSSL 周期快照 **0.20261020.0**，提交
`d3bf4795ad5b79d646cddf2fec687da5b9b502db`。`dependencies/lock.json`
锁定版本、提交、归档和原始源码树 SHA-256、补丁顺序与各补丁哈希，当前 patch ABI 为 5。
上游快照没有稳定 ABI 或 LTS 承诺；更新后要重新完成下述验证。

FetchContent 校验归档，`scripts/dependencies/boringssl.py` 再验证原始树，复制到当前构建目录的
`_deps/solaris_bssl-patched`，执行严格的 `git apply --check` 和 `git apply`。
每次配置校验生成树，拒绝源码/补丁/结果树篡改；补丁变更从干净基线重新生成。
`FETCHCONTENT_SOURCE_DIR_SOLARIS_BSSL` 只能指向同一版本的原始树。
宿主需要 Python 3.9+ 和 Git，交叉编译也在宿主完成这些步骤。

BoringSSL 静态链接并使用 `solaris_bssl` 符号前缀，不安装其头文件，也不在 Solaris 公共 SDK 暴露 `SSL *`。
新增接口在两套 prefix table 中登记，归档符号和安装消费测试继续检查隔离。Brotli **1.2.1**（`db24a98aed38a16de78cc05ca15cdd8dc2a0d92d`）的归档也在 lock 中锁定，只编译 `c/common` 和 `c/dec`，不编译编码器、CLI 或上游测试。符号以 `solaris_brotli_` 私有前缀静态链接；MIT 许可证安装在 `share/Solaris/licenses/brotli/`。裁掉 TLS 时不下载、不编译、不安装 Brotli，即使其他模块仍需要 BoringSSL crypto。

## 固定的出站 ClientHello

基线为 **Chrome 159.0.8154.59**（[macOS stable 版本记录](https://versionhistory.googleapis.com/v1/chrome/platforms/mac/channels/stable/versions/159.0.8154.59/releases)，2026-12-11），以具备 AES 硬件加速、使用域名、无 ECHConfig 的常规桌面 TCP TLS 为准，验证首次握手及 TLS 1.3 恢复。在 macOS arm64 的 Chrome for Testing 同版本上用空白 profile、禁用内置 field-trial 测试配置后抓包确认。只固定 TLS，不模拟 HTTP/2 帧、HTTP 请求、QUIC 或流量形态。没有配置项、浏览器选择或兼容指纹。共享 TLS 载体在建立 SSL 时调用 BoringSSL 接口；不重写扩展字节。

| 项目 | 固定值与参考 |
| --- | --- |
| 版本及套件 | TLS 1.3/1.2。TLS 1.3 为 AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305；TLS 1.2 为 Chrome 的 `ALL:!aPSK:!ECDSA+SHA1:!3DES` 在 AES 加速机器上的顺序，固定到具体套件以避免跨机器漂移。见 [SSLClientSocketImpl](https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/socket/ssl_client_socket_impl.cc) 及其 [DEPS](https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/DEPS) 锁定的 BoringSSL `7968531b8f882e3ab4c38fac8d8674231f40442e` |
| 组和首发 share | `X25519MLKEM768, X25519, P-256, P-384`；只为前两个组生成 share。见 [SSLContextConfig](https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/ssl/ssl_config_service.cc) |
| 签名 | `ML-DSA-44/65/87`，随后 `ECDSA-P256-SHA256, RSA-PSS-SHA256, RSA-PKCS1-SHA256, ECDSA-P384-SHA384, RSA-PSS-SHA384, RSA-PKCS1-SHA384, RSA-PSS-SHA512, RSA-PKCS1-SHA512`；见 `SSLClientSocketImpl::Init` 的 `kVerifyPrefs` |
| ALPN / ALPS | ALPN 由协议调用方决定，无专用协议时缺省 `h2,http/1.1`；仅当发送 `h2` 时用空设置开启新 ALPS 码点 `0x44cd`（17613）。见 [HttpNetworkSession](https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/http/http_network_session.cc) 和 [kUseNewAlpsCodepointHttp2](https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/base/features.cc) |
| GREASE、扩展顺序和证书 | 开启 GREASE、扩展置换、ECH GREASE（不提供真实 ECH）、请求 SCT 与 OCSP staple；与 `SSLClientSocketImpl` 一致。只宣告 Brotli 证书解压（RFC 8879 算法 2），回调要求恰好输出声明的长度且不超过现有 256 KiB 证书上限；见 [ConfigureCertificateCompression](https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/ssl/cert_compression.cc)。SCT/OCSP 广告不新增 CT 或吊销校验策略 |
| 默认扩展 | 采用 BoringSSL 的 TLS 1.2 session ticket（首次为空）、EMS、安全重协商标记及 EC 点格式，TLS 1.3 `psk_dhe_ke`。恢复时 BoringSSL 在最后一个扩展写入真实 `pre_shared_key`（ticket、年龄与 binder）；不发送 0-RTT。见 Chrome 所用 BoringSSL 的 [extensions.cc](https://github.com/google/boringssl/blob/7968531b8f882e3ab4c38fac8d8674231f40442e/ssl/extensions.cc) 及 Chromium [`SSLConfig`](https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/ssl/ssl_config.h#76)。不启用 TLS 重协商、False Start 或试验性服务端 padding |
| 信任锚 ID | `trust_anchors`（`0xca34`）发送 Chrome 159 内置 [Chrome Root Store v45](https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/data/ssl/chrome_root_store/root_store.textproto) 的 28 个 ID，按 [`EncodeTlsRequestedTrustAnchorIDList`](https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/cert/x509_util.cc#801) 字节排序并以单字节长度编码；不加载 Chrome 根证书或动态 MTC 数据。普通 TLS 的信任是系统库与宿主 PEM（见[证书校验与系统信任库](#证书校验与系统信任库)）。若服务端据此选择的链不受信任，连接失败；此版本 [`SSLConnectJob`](https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/socket/ssl_connect_job.cc#451) 不因信任锚校验失败移除扩展重试 |

协议例外：

- DoT 保持 `dot`；DoH 保持仅 `h2`（含 ALPS）与 TLS 1.2 ECDHE+AEAD 子集，避免 HTTP/2 协商到禁用套件；HTTPS 测速只发送 `http/1.1`（无 ALPS），因为它只实现 HTTP/1.1。数字 IP 不发送 SNI。
- REALITY、ShadowTLS v3 均保留仅 TLS 1.3 与禁用恢复，因此不发送 TLS 1.2 套件/版本/扩展、`psk_key_exchange_modes` 或 `pre_shared_key`。认证回调仍对 BoringSSL 最终序列化的 Hello 执行，覆盖 GREASE 与已置换的扩展。REALITY 额外在签名算法末尾允许 Ed25519（服务端认证证书所需），`hybrid` 只发送混合 share，`x25519` 只保留独立 X25519 组和 share。

普通出站 TLS（含 Naive、Trojan、AnyTLS、VLESS+TLS、DoT 与 DoH）共用一个 engine 内存缓存。按 [Chromium `SSLClientSessionCache`](https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/ssl/ssl_client_session_cache.cc) 的最近最少使用策略，最多 1024 键、每键最多两份会话，TLS 1.3 票据取出即消耗，TLS 1.2 可复用。按票据创建时间和 BoringSSL 超时失效，允许系统时钟慢一秒，查找时判定且每 256 次查找扫描过期项。TLS 1.2 客户端超时上限设置为一小时；TLS 1.3 使用协商的票据期限和 BoringSSL 的认证期限。缓存键包括服务端地址和端口、TLS 身份（DNS 名也作 SNI）、不可复用的信任对象 ID，以及 ALPN、最低版本与套件范围；静态 RSA 额外绑定实际对端 IP，载体无法提供该地址时不保存这类会话。参见 [`SSLClientSocketImpl`](https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.59/net/socket/ssl_client_socket_impl.cc#1604)；浏览器的匿名化键和隐私模式不适用于 Solaris。

跨执行器的查找、更新与清理受同一把锁保护，TLS 读写仍只在所属执行器上执行。缓存分配计入 engine I/O 预算，额外限制为预算的八分之一且最多 8 MiB；会话在缓存中为 DER，逐出时清零。不保存到磁盘，未命中或无法存储时仍可完整握手。恢复时重新用信任对象验证原证书链与身份。提交不同的 `network_revision` 或 engine stop 时清空；旧代握手收到的票据不能回填。新信任对象不会使用旧对象的票据。DoT/DoH 现有连接复用、ALPN、请求期限及上游选择不变。

升级时先核对 stable 版本、对应 Chromium 源码和 BoringSSL `DEPS`，从干净状态抓取真实 Chrome 的首个与恢复后的 TCP Hello（域名、无 ECHConfig），比较套件、组、share、签名、有序 ALPN、ALPS、信任锚列表和无 GREASE 扩展集合。不要依据单次抓包固定扩展顺序或 GREASE 值。更新 `src/transport/tls/tls.c`、生成的信任锚数据、版本化的 [抓包基线](../../tests/support/transport/chrome_159.0.8154.59.json) 与 CMake 测试入口，再执行握手及构建矩阵验证。`tests/support/transport/tls_client_hello.py` 可通过 `--chrome-record` 和 `--chrome-resumed-record` 读取 Chrome 为 `capture.example` 发出的原始 TLS 记录。普通基线 JA4：`t13d1517h2_8daaf6152771_cb7bf5808d99`，TLS 1.3 恢复：`t13d1518h2_8daaf6152771_e2d80978ab2e`。基线不代表 Chrome 的所有平台、企业策略或 Finch 灰度试验。

## 证书校验与系统信任库

信任对象（`solaris_tls_context_create_ex`）由宿主 PEM 和可选的操作系统信任库组成，宿主侧规则见 [SDK](SDK.md#代理配置的准备与提交)。PEM 与系统库只影响证书校验和会话缓存中的信任对象 ID（新信任对象不复用旧票据），不改变 ClientHello 与信任锚 ID。

- 能列出根证书的平台（Windows、Android、Linux 等 POSIX）由 `tls_system_roots` 的 `load` 在进程内读取一次，之后每个信任对象把这些证书与宿主 PEM 一并加入自己的 `X509_STORE`，握手沿用 BoringSSL 原有的链与 DNS/IP 身份校验及恢复时重校验。读取发生在创建信任对象的 prepare/probe 后台工作中，不在 owner 上。
- Apple 平台无法枚举系统根证书（iOS 没有接口），由 `evaluate` 校验：信任对象在每个 SSL 上设置 custom verify。若有宿主 PEM，先在 owner 上用同一 `X509_STORE` 同步校验，命中即通过；否则把证书链（`CRYPTO_BUFFER` 引用）交给 owner 事件循环的 libuv 线程池，调用 `SecCertificateCreateWithData`、`SecPolicyCreateSSL(true, 身份)` 与 `SecTrustEvaluateWithError`。期间握手停在 `SSL_ERROR_WANT_CERTIFICATE_VERIFY`，任务持有 stream 的 scope 引用，完成后回到 owner 继续握手；取消时尝试 `uv_cancel`，已开始的评估跑完后才释放。会话恢复同样经过该回调重新评估。评估失败按证书不受信任（EACCESS）处理，其他错误（如内存不足）直接关闭连接。
- `SOLARIS_TRUST_PEM_ONLY` 或裁掉该模块时只有 PEM，路径与旧版相同。宿主 PEM 上限 `SOLARIS_TRUST_PEM_MAX_BYTES`（4 MiB）与握手证书链上限（256 KiB）相互独立。

## Naive HTTP/2 CONNECT

`naive` 出站使用上节的 Chrome TLS，ALPN 提供 `h2,http/1.1`，选中其他协议（含未选中）时在发送 HTTP/2 preface 前失败。Naive 选择共享 HTTP/2 client 的 Chrome 模板；DoH 也使用私有 nghttp2，但不使用此 HTTP/2 帧模板。基线是 Chromium **159.0.8154.59** 的默认代理 CONNECT 路径：

| 项目 | 线路值 |
| --- | --- |
| 连接 preface | 标准 24 字节 magic；非 ACK SETTINGS 依次为 `HEADER_TABLE_SIZE=65536`（1）、`ENABLE_PUSH=0`（2）、`INITIAL_WINDOW_SIZE=6291456`（4）、`MAX_HEADER_LIST_SIZE=262144`（6），随后 stream 0 的 `WINDOW_UPDATE` 增量 `15663105`，连接接收窗口为 15 MiB |
| CONNECT 字段顺序 | `:method=CONNECT`、`:authority=host:port`（IPv6 加方括号）、`user-agent`（Chrome 159 macOS 缩减 UA）、可选 `proxy-authorization: Basic …`，再附加 `padding`。无 `:scheme`、`:path`、`host`、`proxy-connection` 或 `priority` 字段 |
| 优先级 | CONNECT HEADERS 带 RFC 7540 五字节优先级：exclusive，初始父流为 0，已有活动 CONNECT 时依附最新的前序活动流；`LOWEST` 映射到权重 147（线路值 146）。无独立 PRIORITY / PRIORITY_UPDATE 帧 |

源代码见 Chromium [HTTP/2 默认参数](https://github.com/chromium/chromium/blob/159.0.8154.59/net/http/http_network_session.cc#L48-L70)、[发送 preface 与连接窗口](https://github.com/chromium/chromium/blob/159.0.8154.59/net/spdy/spdy_session.cc#L2249)、[代理优先级](https://github.com/chromium/chromium/blob/159.0.8154.59/net/http/http_proxy_connect_job.cc#L278)、[依赖关系](https://github.com/chromium/chromium/blob/159.0.8154.59/net/spdy/http2_priority_dependencies.cc#L22-L51) 与 [CONNECT 字段转写](https://github.com/chromium/chromium/blob/159.0.8154.59/net/spdy/spdy_http_utils.cc#L199-L236)。共享模板按 Chrome 顺序排列已知伪字段，保留调用方普通字段的次序。固定 nghttp2 不序列化旧优先级参数，因此模板为单帧请求 HEADERS 补上这五字节，不更改 HPACK 块或 nghttp2 状态。HPACK 索引、动态表利用及编码由 nghttp2 决定；认证与 padding 主动标记为不索引。帧调度、复位流量、窗口更新节奏、TLS record 边界和 Chromium 的其他网络状态不能逐字节等同。`naive_protocol_contract` 检查原始 preface、SETTINGS、WINDOW_UPDATE、优先级及解压后的字段顺序；`http2_client_h2c_contract` / `http2_client_tls_contract` 用独立帧级对端验证多请求、流控、RST/GOAWAY 和实际 TLS 线路上的 Chrome 模板；`naive_interop_contract` 验证首批 CONNECT 等待各自的 200、后续 fast open 和重连行为。

padding 基础帧见 [NaiveProxy 协议说明](https://github.com/klzgrad/naiveproxy/blob/6acbded5dc48d0c5abcb08364c6bcdbf451329b1/README.md#padding-protocol-an-informal-specification)。请求头使用 sing-box v1.13.0 出站所用的 [`cronet-go::generatePaddingHeader`](https://github.com/SagerNet/cronet-go/blob/17c7ef18afa6/naive_conn.go#L23-L34) 算法：在 30–61 字节均匀取长（不同于 NaiveProxy 请求的 16–32），前 16 字符从 ``!#$()+<>?@[]^`{}`` 的 16 字符集独立选择，其余为 `~`。每个方向独立处理前 8 个帧：2 字节大端有效载荷长度（最多 65535）、1 字节 padding 长度（客户端均匀取 0–255），随后是载荷和 padding（发送全零，接收忽略内容）。其后直通。截断帧关闭子流。200 响应有 `padding` 就启用，缺省直通；若有 `padding-type-reply` 则显式 `0`/`1` 优先，其他值拒绝。

时序以 NaiveProxy `6acbded5` 为准：[`NaiveProxyDelegate`](https://github.com/klzgrad/naiveproxy/blob/6acbded5dc48d0c5abcb08364c6bcdbf451329b1/src/net/tools/naive/naive_proxy_delegate.cc#L67-L77) 在构建请求时仅对已知 padding 模式的代理启用 fast open，[`SpdyProxyClientSocket`](https://github.com/klzgrad/naiveproxy/blob/6acbded5dc48d0c5abcb08364c6bcdbf451329b1/src/net/spdy/spdy_proxy_client_socket.cc#L528-L541) 否则等待本流响应。Solaris 首次有效 200 前提交的流各自等待自己的 200 才发送 DATA；后续流采用本执行器此代理最近一次有效 200 的模式，可以提前发送 DATA。仅重建 HTTP/2 连接不清空模式；新出站实例重新探测。已有提前编码数据时模式不一致则关闭本流、不重放。未收到有效 200 不交付代理 DATA。

两种客户端的时序并不相同。sing-box v1.13.0 调用 `DialEarly`，但 [`cronet-go::DialEarly`](https://github.com/SagerNet/cronet-go/blob/17c7ef18afa6/naive_client.go#L437-L458) 将 `writeWaitHeaders` 设为真，[`BidirectionalConn::Write`](https://github.com/SagerNet/cronet-go/blob/17c7ef18afa6/bidirectional_conn.go#L175-L187) 对每条流等待响应头，且 [`naiveConn`](https://github.com/SagerNet/cronet-go/blob/17c7ef18afa6/naive_conn.go#L191-L239) 固定使用 padding，不协商模式。固定 sing-box v1.12.12 入站的 [`ServeHTTP`](https://github.com/SagerNet/sing-box/blob/v1.12.12/protocol/naive/inbound.go#L139-L175) 在认证成功才发送 200 并进入路由；Go HTTP/2 把提前 DATA 缓冲在 `request.Body`，认证失败不消费或路由该数据。

UoT v2 使用该版本的 [`common/uot/router.go`](https://github.com/SagerNet/sing-box/blob/v1.12.12/common/uot/router.go#L55-L73)。v1.12.12 还没有 Naive 出站；v1.13.0 的 [`naiveDialer.DialContext`](https://github.com/SagerNet/sing-box/blob/v1.13.0/protocol/naive/outbound.go#L269-L275) 把 UoT 委托给同一 `cronet-go` 客户端，后者 [正常生成并消费 padding 字节](https://github.com/SagerNet/cronet-go/blob/17c7ef18afa6/naive_conn.go#L44-L110)。但 v1.12.12 入站的 [`naiveH2Conn.write`](https://github.com/SagerNet/sing-box/blob/v1.12.12/protocol/naive/inbound_conn.go#L280-L299) 在 `Write` 路径声明了随机 padding 长度，却未追加相应字节；[`WriteBuffer`](https://github.com/SagerNet/sing-box/blob/v1.12.12/protocol/naive/inbound_conn.go#L322-L343) 则正确追加。其 UoT [`WritePacket`](https://github.com/SagerNet/sing/blob/v0.7.13/common/uot/conn.go#L125-L149) 通过非向量化的 `Write` 走前一路径。

因此，固定 sing-box 组合中，UoT 子流的旧式 `padding` 回复只按声明的有效载荷长度读取前 8 个帧，忽略第 3 字节的虚报长度。不猜测 HTTP/2 DATA 边界，不放松有效载荷截断的校验。TCP、所有上行写入以及显式 `padding-type-reply=1` 的回复仍用标准 variant 1。未修改的固定 sing-box 验证双向 UoT（IPv4、IPv6、域名及多目的，含 8 帧切换）；另有显式协商的受控回程测试。不把此旧式回程规则外推到未标明版本的其他 sing-box 服务端。未验证真实 NaiveProxy/Caddy，也不实现 TCP TLS 以外的 QUIC/HTTP/3。

## WebSocket 与 HTTP Upgrade 握手

`network=ws` 与 `network=httpupgrade` 共用一个 HTTP/1.1 Upgrade 客户端（`src/transport/upgrade/client.c`），请求固定为 Chromium **159.0.8154.59** 新建 WebSocket 连接的开场握手。依据如下（均为该标签的源码）：

| 项目 | 线路值 | 依据 |
| --- | --- | --- |
| ALPN | 只提供 `http/1.1`，不提供 `h2`，因此也没有 ALPS；其余 ClientHello 同上节共享基线 | WebSocket 连接池固定 `AlpnMode::kHttp11Only`（[client_socket_pool.cc#L244-L256](https://github.com/chromium/chromium/blob/159.0.8154.59/net/socket/client_socket_pool.cc#L244-L256)），映射为 `alpn_protos = {http/1.1}`（[connect_job_params_factory.cc#L71-L74](https://github.com/chromium/chromium/blob/159.0.8154.59/net/socket/connect_job_params_factory.cc#L71-L74)）；新连接不走 HttpStreamPool，也不请求 HTTP/2（[http_stream_factory_job.cc#L843-L850](https://github.com/chromium/chromium/blob/159.0.8154.59/net/http/http_stream_factory_job.cc#L843-L850)、[#L1012-L1024](https://github.com/chromium/chromium/blob/159.0.8154.59/net/http/http_stream_factory_job.cc#L1012-L1024)） |
| 请求行与前四个字段 | `GET <path> HTTP/1.1`、`Host`（非缺省端口时带端口）、`Connection: Upgrade`、`Pragma: no-cache`、`Cache-Control: no-cache` | `BuildRequestHeaders` 先写 Host 与 `Connection: keep-alive`，`LOAD_BYPASS_CACHE` 时写 Pragma/Cache-Control，再合并额外字段（[http_network_transaction.cc#L1486-L1536](https://github.com/chromium/chromium/blob/159.0.8154.59/net/http/http_network_transaction.cc#L1486-L1536)）；`SetHeader` 原位替换值，故 `Connection` 留在第二位、值为 `Upgrade`（[http_request_headers.cc#L191](https://github.com/chromium/chromium/blob/159.0.8154.59/net/http/http_request_headers.cc#L191)、[#L303-L307](https://github.com/chromium/chromium/blob/159.0.8154.59/net/http/http_request_headers.cc#L303-L307)）；WebSocket 请求的 load flags 为 `LOAD_DISABLE_CACHE \| LOAD_BYPASS_CACHE`（[websocket_stream.cc#L194](https://github.com/chromium/chromium/blob/159.0.8154.59/net/websockets/websocket_stream.cc#L194)） |
| `User-Agent` | 与 XHTTP 相同的 Chrome 159 Windows 缩减 UA | Blink 传入执行上下文的 UA（[websocket_channel_impl.cc#L376-L377](https://github.com/chromium/chromium/blob/159.0.8154.59/third_party/blink/renderer/modules/websockets/websocket_channel_impl.cc#L376-L377)），浏览器进程把它作为第一个额外字段（[websocket_connector_impl.cc#L153-L156](https://github.com/chromium/chromium/blob/159.0.8154.59/content/browser/websockets/websocket_connector_impl.cc#L153-L156)、[services/network/websocket.cc#L800-L815](https://github.com/chromium/chromium/blob/159.0.8154.59/services/network/websocket.cc#L800-L815)） |
| `Upgrade`、`Origin`、`Sec-WebSocket-Version` | `websocket`、`https://<Host>`（ws 明文为 `http://`，去掉缺省端口）、`13` | [websocket_stream.cc#L162-L175](https://github.com/chromium/chromium/blob/159.0.8154.59/net/websockets/websocket_stream.cc#L162-L175)、[websocket_handshake_constants.h](https://github.com/chromium/chromium/blob/159.0.8154.59/net/websockets/websocket_handshake_constants.h) |
| `Accept-Encoding`、`Accept-Language` | TLS 为 `gzip, deflate, br, zstd`，明文为 `gzip, deflate`；`en-US,en;q=0.9` | `URLRequestHttpJob` 在 UA 之后追加（[url_request_http_job.cc#L493-L499](https://github.com/chromium/chromium/blob/159.0.8154.59/net/url_request/url_request_http_job.cc#L493-L499)、[#L763-L777](https://github.com/chromium/chromium/blob/159.0.8154.59/net/url_request/url_request_http_job.cc#L763-L777)）；br/zstd 只在加密 scheme 或 localhost 上提供（[http_request_headers.cc#L232-L275](https://github.com/chromium/chromium/blob/159.0.8154.59/net/http/http_request_headers.cc#L232-L275)） |
| 末尾字段 | 用户额外字段（Cookie 所在位置）、`Sec-WebSocket-Key`（16 字节随机数的 base64）、`Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits` | 握手流最后写 Key，再按 Extensions、Protocol 顺序追加（[websocket_basic_handshake_stream.cc#L278-L281](https://github.com/chromium/chromium/blob/159.0.8154.59/net/websockets/websocket_basic_handshake_stream.cc#L278-L281)、[websocket_handshake_stream_base.cc#L46-L56](https://github.com/chromium/chromium/blob/159.0.8154.59/net/websockets/websocket_handshake_stream_base.cc#L46-L56)）；扩展串见 [websocket_handshake_stream_create_helper.cc#L42](https://github.com/chromium/chromium/blob/159.0.8154.59/net/websockets/websocket_handshake_stream_create_helper.cc#L42) |

压缩扩展只为指纹而提供：101 响应带任何 `Sec-WebSocket-Extensions` 时连接失败（ENOTSUP），不实现 permessage-deflate。WS 像 Chrome 一样要求恰好一个 `Upgrade: websocket`、`Connection` 含 `upgrade` 且 `Sec-WebSocket-Accept` 正确；未提供子协议，响应带 `Sec-WebSocket-Protocol` 也失败。HTTP Upgrade 与 Xray `ConnRF` 一致只检查状态、Upgrade 与 Connection。客户端帧是每次写入一个 FIN 二进制帧，掩码每帧取自 engine 随机源。

未能确认的部分：没有抓取真实 Chrome 的 WebSocket 握手（需要下载 Chrome for Testing），以上顺序来自源码阅读，并由 `runtime_ws_grpc_contract` 在线路上核对 Solaris 自身的输出。WebSocket 路径（`services/network/websocket.cc`、`net/websockets/`）中未见 `Sec-Fetch-*` 或 client hints 的添加，但未用抓包证实；`Accept-Language` 取决于浏览器语言设置，`br`/`zstd` 的开关缺省值未在源码中核对；`Origin` 在浏览器里是页面来源，Solaris 假定同源页面；Chrome 发送消息时的分片与 ping 行为不模拟。

## gRPC

`network=grpc` 走共享 HTTP/2 client 的 Chrome 159 模板（见上节 Naive），TLS ALPN 用缺省 `h2,http/1.1`，只接受 `h2` 或未选（REALITY）。请求字段按 grpc-go v1.84.0（固定 Xray 所用）[`createHeaderFields`](https://github.com/grpc/grpc-go/blob/v1.84.0/internal/transport/http2_client.go#L592-L598) 的顺序：`:method POST`、`:scheme`、`:path /<服务>/Tun`、`:authority`、`content-type: application/grpc`、`user-agent`、`te: trailers`，伪字段再按 Chrome 顺序排列。TLS 与 HTTP/2 帧像 Chrome，但浏览器不会发出 gRPC 请求（`te: trailers`、`application/grpc` 及其消息流），这一层没有可信的浏览器伪装；Xray 也注明不建议给 gRPC 设浏览器 UA。Xray 在自建的 TLS 连接上用不安全凭据驱动 grpc-go，线路内的 `:scheme` 为 `http`；Solaris 在 TLS/REALITY 上发送 `https`，该值只在加密层内可见，Xray 服务端不检查。

## 已实现的补丁

| 顺序 | 文件 | 能力 |
| --- | --- | --- |
| 1 | `0001-client-hello-auth.patch` | ClientHello random/session ID 定长认证回调；内部状态、wire、transcript 和 PSK binder 同步 |
| 2 | `0002-record-auth-and-finished.patch` | 首条受保护记录的 AEAD 事务试探、原记录回退、精确 Client Finished 密文记录捕获 |
| 3 | `0003-peer-auth-and-session-binding.patch` | ServerHello 认证后的证书认证替代；绑定身份、SNI 和配置代际的可序列化恢复票据 |
| 4 | `0004-eager-and-hybrid-key-shares.patch` | TLS 1.2 提前生成并复用 X25519/P-256/P-384；TLS 1.3 hybrid 中的 X25519 派生 |
| 5 | `0005-disable-client-resumption.patch` | 按连接禁止 TLS 1.2/1.3 恢复、ticket/PSK 广告和缓存回调 |

所有设置只作用于单个 SSL，必须在第一次握手前完成；普通 TLS 不启用这些扩展。
回调同步执行，输入和借用输出仅在约定期间有效，不得重入握手/I/O 或释放 SSL。
调用方持有 callback context 至 SSL 释放。认证状态属于当前连接，不在 SSL_CTX 或不同连接间继承。
带 ClientHello 认证回调的连接重建使用新的 SSL；`SSL_clear` 会清除认证结果，旧 Hello 回调不能在同一对象重跑。

密码、认证消息和数据封装留在协议层。补丁没有新增 registry 类型、YAML 字段或占位成功路径。
补丁契约测试使用 `tests/support/transport/tls_profiles/` 下的独立客户端，它们不进入发布库。生产 REALITY 客户端位于 `src/transport/tls/reality.c`。
Vision 继续使用已实现的分方向 raw 接口，不需要额外修改 BoringSSL。

## ClientHello 与 key share

`SSL_set_solaris_client_hello_callback` 接收完整 ClientHello（含四字节握手头），仅允许替换声明的
32 字节 random/session ID。库更新内部 `client_random`/`session_id` 后再进入 transcript。
有 PSK 时，回调输入的 binders 先清零但保留长度前缀，提交字段后使用上游 binder 算法重新计算。
失败不发送 ClientHello；未知 flags、空回调、握手中重配置均拒绝。

TLS 1.3 要求固定 min/max 为 1.3；TLS 1.2 必须同时启用 eager key share 且固定版本为 1.2。
实际 ECH（有 ECHConfig）、DTLS、QUIC、early data、重协商和 HelloRetryRequest 不与 Hello 认证组合。ECH GREASE 没有内层 Hello，可与认证回调组合。

- `SSL_solaris_client_hello_x25519` 使用独立 X25519 share，保持原接口语义。
- `SSL_solaris_client_hello_x25519_for_group` 显式选择独立 X25519 或 X25519MLKEM768 的 X25519 部分。
  派生在拥有私钥的 key-share 对象内完成，不导出或消耗私钥；低阶点、缺失 share 和回调外调用失败并清零输出。
- `SSL_set1_solaris_eager_key_shares` 配置最多三个不重复的 X25519/P-256/P-384，在 TLS 1.2 Hello 前生成。
  `SSL_get0_solaris_eager_key_share` 仅在 Hello 回调内借用编码后的公钥。
  ClientKeyExchange 使用选中组的同一密钥；未准备的组、静态 RSA/PSK 套件拒绝，不能重新生成另一把密钥。
  仅 session ID 的 TLS 1.2 恢复被丢弃并重新完整握手；ticket 恢复仍可用。

## 记录认证与 Finished

`SSL_set_solaris_record_auth_callback` 只处理第一条完整受保护的服务端记录。
支持 TLS 1.2/1.3 的 AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305；CBC 不进入试探。

1. 保留原始 header、密文、cipher 和 sequence，给回调一份有界密文 body 副本。
2. 回调只能改副本，不能改变 header、长度或序号，也不能直接提交明文或宣称 AEAD 成功。
3. 使用当前 AEAD 验证候选。成功才把明文放回库自己的输入缓冲，并按原路径推进一次序号。
4. 候选失败清理临时明文和本次试探的错误。默认终止；显式 `SSL_SOLARIS_RECORD_ALLOW_FALLBACK`
   才会验证未修改的原记录，回退成功仍是未认证状态。

`SSL_get_solaris_record_auth_result` 在回调中和握手未完成时返回 PENDING；候选失败返回 REJECTED；
仅在候选验证和完整 TLS 握手均成功后返回 OK。证书链、身份、CertificateVerify 和 Finished 校验仍保留。

`SSL_enable_solaris_client_finished_capture` 把 Client Finished 隔离成自己的完整 TLS 记录，保存准确密文，
总量上限 4096 字节；BIO 分片或 WANT_WRITE 重试不会重复捕获。
`SSL_get0_solaris_client_finished` 在完整握手成功且 flight 已提交到 BIO 后提供借用视图。
使用内存 BIO 时，调用方还必须等真实 carrier write 完成，才能发送协议后续数据或进行 raw 切换。
Solaris 现有 TLS/stream 屏障在后续协议接线中仍须保持。

## ServerHello 认证与恢复隔离

`SSL_set_solaris_peer_auth_callback` 用于 JLS 一类替代证书认证的 TLS 1.3 profile，必须同时配置 RANDOM Hello 回调。
它接收已完成结构解析的原始 ServerHello；回调必须对本次消息做密码认证。
只有返回成功的当前握手才能采用替代链认证和 CertificateVerify 签名验证路径。
签名消息的结构、非空签名、允许的算法及公钥类型检查保留，transcript 和 Finished 验证始终保留。
认证失败直接终止，不以普通证书成功作为协议成功。

`SSL_get_solaris_peer_auth_result` 仅在认证和完整握手完成后返回 OK。
替代认证下 `SSL_get_verify_result` 保留 `X509_V_ERR_APPLICATION_VERIFICATION`，不伪装为 PKIX 验证通过。
record auth 与 peer auth 互斥；peer auth 不与 eager TLS 1.2、ECH、DTLS、QUIC、early data、PAKE 或重协商组合。

设置时传入 32 字节 `identity_context`，代表协议、用户、逻辑服务端和配置 generation，不放入密码材料。
库还自动绑定本次 SNI。收到 ticket 后，用该 ticket 的 PSK 为上下文生成标记，保存为私有 ASN.1 `[100]` 字段。
序列化和 session 复制保留标记，握手配置释放后仍能正确签发标记；字段长度、版本、客户端角色和 QUIC 标记严格校验。

普通 TLS ticket 不升级为替代认证 ticket，替代认证 ticket 不进入普通 TLS 恢复。
身份/generation/SNI 不一致或标记改变时不发送 PSK，仍以已选 profile 完成新的完整认证握手。
恢复时也重新认证 ServerHello。session 对象的可信存储由调用方负责。

## 禁用恢复

`SSL_disable_solaris_resumption` 丢弃提供的 session，不发送 TLS 1.2 session-ticket、TLS 1.3
pre_shared_key/psk_key_exchange_modes 扩展，不向调用方交付可缓存的新 ticket/session。
收到的 TLS 1.3 ticket 仍按正常消息语法处理，但不触发缓存回调；配置释放后策略仍有效。
外部 PSK、PAKE、early data、DTLS、QUIC 和重协商组合明确拒绝。
普通连接及其他 SSL 对象的恢复行为不受影响。

这是 REALITY/ShadowTLS profile 的必要设置。上游 `SSL_OP_NO_TICKET` 只控制 RFC 5077，不能代替 TLS 1.3 策略。
对完整 Hello 认证的协议不能在回调后再引入会改变认证输入的 PSK binder。

## 协议映射与验证范围

| 协议 | 使用的能力与约束 | 已验证的 TLS 层范围 |
| --- | --- | --- |
| REALITY | Hello SID、显式组 ECDH、custom certificate verify、禁用恢复；仅 TLS 1.3，显式允许 Ed25519，保留真实 CertificateVerify 与 Finished | 固定 Xray 的 VLESS/Vision/XUDP 和固定 sing-box v1.12.12 的 AnyTLS/UoT；错误公钥、short ID、时间及普通证书拒绝，不发送代理数据 |
| ShadowTLS v3 | Hello SID HMAC、禁用恢复；TLS 下方的 HMAC/XOR wrapper 和握手后的独立数据 HMAC | 严格 TLS 1.3、真实证书/身份校验、双向数据、错误密码和身份拒绝 |
| Restls | Hello SID、record probe、Finished；TLS 1.2 使用 eager public keys | TLS 1.3 完整/恢复，TLS 1.2 X25519/P-256/P-384 完整/恢复，双向数据；错误密码/身份、未认证回退拒绝转发 |
| JLS v3 | Hello random、peer auth、PSK binder 和身份标记 | 完整/恢复/序列化/复制/配置释放；不同用户/SNI/generation 隔离，错误凭据、SH、空签名、未知算法和错误 Finished 拒绝 |

Restls 的 XOR 只修改指定位置起的前 16 字节；TLS 1.2 GCM 的显式 nonce 处理由 profile 决定。
Client Finished 参与首个应用记录认证的情形是 TLS 1.3 和 TLS 1.2 恢复；TLS 1.2 完整握手不加入该项。
当前固定 Xray 要求先提供 X25519MLKEM768，可再提供 X25519；两者均提供时用独立 X25519 share 做 REALITY 认证，与 TLS 最终选中的组无关。
REALITY 在 Hello 回调中以 HKDF-SHA256（`REALITY` 标签）派生认证密钥，以 AES-256-GCM 把版本、秒级时间与 short ID 写入 session ID；关联数据为将 session ID 清零后的 ClientHello。
服务端证书的 Ed25519 公钥与证书签名处的 HMAC-SHA512 必须匹配；普通 PKI 证书不能作为回退。未完成认证不报告 TLS open 成功；成功后直接暴露现有 TLS carrier（含 Vision 的 raw 能力）。

REALITY 与严格 ShadowTLS v3 已接入[原生配置](CONFIGURATION_AND_SDK.md)；Restls/JLS 仍只有补丁层验证。REALITY 不实现 spider 或附加 ML-DSA 验证；ShadowTLS 非严格模式与旧版本不支持。两者均使用上述共享 ClientHello。

## 验证入口

- `tls_patch_contract`：Hello/transcript、PSK binder、身份/版本/HRR 与 callback 生命周期。
- `tls_record_patch_contract`：三种 AEAD 的 TLS 1.2/1.3 候选成功、原记录回滚、篡改/回调失败、CBC 拒绝；7 字节 BIO 写、3 字节输入和精确 Finished。
- `tls_key_patch_contract`：提前生成的公钥与实际 ClientKeyExchange 一致、TLS 1.2 ticket 与 session-ID 行为、缺失组及 hybrid 派生。
- `tls_resumption_patch_contract`：线上的扩展、输入 session 丢弃、缓存抑制、普通连接不受影响与 early-data 拒绝。
- `tls_policy_patch_contract`：参数/输出归零、DTLS/QUIC/ECH、认证模式冲突和外部 PSK 拒绝，失败前不输出 Hello。
- `tls_profiles_interop_contract`：固定独立 Go 服务端的 53 个场景；包括由真实流量密钥重新生成合法 AEAD 标签的错误 Finished/签名算法。
- `reality_config_*_contract`、`runtime_vless_reality_contract`、`runtime_anytls_reality_contract`：从原生配置经 SDK 验证 TLS 安全模块、裁剪、TCP/双栈 UDP；Vision 在线路上比对双向内层 raw 记录，失败场景抓取线路数据以确认未发送代理载荷。
- `tls_client_hello_contract`：从独立回环 TCP 监听器抓取 Solaris 首个 Hello，验证 GREASE、顺序、扩展集合、置换、ALPN/ALPS、JA4 及 REALITY 和 ShadowTLS 差异。
- `proxy_network_contract`、`runtime_ws_grpc_contract`：WebSocket/HTTP Upgrade 握手逐字节（字段顺序、值、Accept 计算、响应校验），以及服务端优先 `h2` 的 TLS 对端证明 WS/HTTP Upgrade 只提供 `http/1.1`。
- `tls_recipe_contract`、`crypto_symbols`、`brotli_private_symbols`、`installed_consumer`：补丁完整性、隔离和 SDK 消费。
- parser fuzz 的 session 入口使用独立握手生成的 ticket，检查扩展后的 session 解析和序列化往返；运行方式见 [测试规范](TESTING.md)。

升级或修改补丁还需运行普通 TLS、Vision raw、现有协议、共享/静态安装消费、ASan/UBSan、TSan 和裁剪检查。
实际结果见 [开发计划](DEVELOPMENT_PLAN.md)。

固定参考：

- [BoringSSL 集成约定](https://github.com/google/boringssl/blob/d3bf4795ad5b79d646cddf2fec687da5b9b502db/INCORPORATING.md)
- [Xray REALITY 客户端](https://github.com/XTLS/Xray-core/blob/a4a3dff5b20c2faae567b742c172c7b95e75c083/transport/internet/reality/reality.go)
- [ShadowTLS v3 规范](https://github.com/ihciah/shadow-tls/blob/02dd0bc7bae8a2011729f95021690e694fd8e43e/docs/protocol-v3-en.md)
- [Restls 握手](https://github.com/MetaCubeX/restls-client-go/blob/6566c5f8a24420fbaeb27bc74deea2597a30f4a7/handshake_client.go)、[记录与服务端](https://github.com/MetaCubeX/restls-client-go/blob/6566c5f8a24420fbaeb27bc74deea2597a30f4a7/restls_server.go)
- [JLS 认证](https://github.com/MetaCubeX/jls-tls/blob/67adc0e2f79630fcf80f0b65278d4d1a094b812b/jls.go)

实际对端的 Go module 版本和 checksum 固定在 `tests/support/transport/tls_profiles_peer/go.mod`、`go.sum` 与依赖 lock。

# Solaris Core 性能复盘

状态：本地调查，不是性能承诺或数据面重构。基线源码 `048682b`；没有改动 `src/` 或 `include/`。约束见[架构](ARCHITECTURE.md)、[数据面](M1_DATA_PATH.md)、[UDP](UDP_NAT.md)和 [TUN](TUN.md)。

## 结论

- **先核对 TCP 交互写入的 Nagle 策略。** 在 Linux loopback 的 64 KiB 请求/回显测试中，开 `TCP_NODELAY` 将单流中位数 **1.48→201 MiB/s**（配对 117–176×），消除了约 42 ms/块的尾等待；不是对长时间流水传输的普遍倍率。应先用实际 RTT/小包测试验证 portable socket 策略。
- **先减少不必要的所有权转换，不要追求端到端「零复制」。** SOCKS5 稳态入向保留原 buffer，独立 A/B 少 2 B/B 复制、约 19% 分配；VLESS/Vision 只复用可透传的完整 immutable buffer，又分别少约 5% / 9–10% 分配。吞吐增益未证实；改动小，值得做，不应为此重写通用 codec。
- **小报文先看每包固定成本。** Direct UDP 每往返 9 次分配、4 次接收与 2 次发送调用；DNS 缓存命中仍约 14 次分配；SDK TUN TCP 每个 1,200 B 回环量约 11 次分配。吞吐不能按 worker 数外推：TUN 栈和 DNS 监听仍是单 owner。
- **聚集已有批次有效；为了聚集而等待不一定有效。** 4 个就绪块合并 `writev` 省 3 次发送调用；单 UDP 数据报的 header + payload 换成向量，不减少调用，微基准还变慢。不加普遍 sleep/timer 聚包。
- **不值得**现在做全局 SoA、pointer tagging、自写 SIMD、通用 slab 或 lock-free ring。既有结构已消除一些复制和队列分配；只优化测到的边界。优先级见末节。

## 复现

在 macOS 或 Linux 本机运行；不需要公网代理、真实 TUN、root 或 Python 第三方包。全模块构建，Python ≥3.9（不要用 `-O`，fixture 有完整性断言），代理用仓库锁定版本的独立本地对端；SSL 证书由 `openssl` CLI 临时生成。基线使用 SDK 公共库、优化构建带符号，不使用 ASan/TSan。先构建现有测试对端（也可传入已有的同版本二进制）：

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
ctest --test-dir build

cmake -S . -B build-perf -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DSOLARIS_BUILD_TESTS=OFF -DSOLARIS_BUILD_BENCHMARKS=ON
cmake --build build-perf --parallel
H=build-perf/tests/bench/solaris_bench_host
CASES=tcp,udp,ss,ss2022,vless-tls,vless-vision,tun-tcp,tun-udp,dns
python3 tests/bench/relay.py "$H" --cases "$CASES" --workers 1,2,4 --flows 1,8,64 --repeats 5 \
  --sing-box build/reference-tools/sing-box --xray build/reference-tools/main > baseline.jsonl
python3 tests/bench/summarize.py < baseline.jsonl > baseline.csv
python3 tests/bench/relay.py "$H" --cases tun-tcp,tun-udp --repeats 5 > tun-latency.jsonl
build-perf/tests/bench/solaris_bench_experiments > experiments.csv  # --smoke 只做短验证

# macOS：计数和采样分开跑，不使用这两次运行的墙钟速度作为基线。
python3 tests/bench/relay.py "$H" --cases "$CASES" \
  --sing-box build/reference-tools/sing-box --xray build/reference-tools/main \
  --counts build-perf/tests/bench/libsolaris_bench_counts.dylib > counts.jsonl
python3 tests/bench/summarize.py < counts.jsonl > counts.csv
python3 tests/bench/relay.py "$H" --cases "$CASES" --workers 1 --flows 1 --repeats 1 --scale 50 \
  --sing-box build/reference-tools/sing-box --xray build/reference-tools/main --sample-dir samples

# 既有索引微基准（这里是 Debug；不与转发基线比较）。
cmake --build build --target solaris_route_bench
for i in 1 2 3 4 5; do build/solaris_route_bench; done
```

`relay.py "$H"` 默认只跑 TCP/UDP Direct、两种 TUN 和 DNS，无需 Go 对端；单轮冒烟可加 `--workers 1 --flows 1 --repeats 1`。`--compare-host /path/to/second/solaris_bench_host` 对同一格逐对交替 AB/BA。`SOLARIS_BUILD_BENCHMARKS` 默认 OFF，所有 benchmark 目标不注册 CTest、不安装。上述默认 Debug 构建在 macOS 验证 147/147 CTest 通过。Linux 若 GCC 15 优化构建报 `src/config/image/compile.c:19` 的既有 `-Werror=format-truncation`，仅给**独立 benchmark build**加 `-DCMAKE_C_FLAGS=-Wno-error=format-truncation`；不改全局编译策略。

## 基线方法

Apple M5 arm64、macOS 27.2.1、AppleClang 21.0.0、CMake 4.5.1、Python 3.14.7。每格 5 次，主矩阵和计数矩阵各 405 条，以同一次矩阵轮换起点、交替正反序；A/B 原型按格交替 AB/BA，微基准在同进程交替 9 次。**机器还有其他构建/测试任务**，频率、调度、Python、Go 对端、loopback 和 TCP 分段都会波动；给中位数与 min–max（完整 CSV 可由 JSONL 生成），不把差几个百分点当作加速。例：Vision 1w/1 流一次跌至 31 MiB/s，中位 402；不删除离群值。

- TCP：公共 SDK SOCKS5 入站，每 worker 一个监听，驱动断言监听实际 owner 分布；暖连接后 64 KiB 写入并完整 echo，无建连/握手时间。延迟另测 1 KiB 往返。SS 使用 AES-128-GCM / 2022 BLAKE3 AES-128-GCM，sing-box v1.12.12；VLESS+TLS 也是 sing-box；Vision 使用 Xray 26.10.31 和真实内层 TLS 1.3 echo（不是单纯配置 flow 的明文测试）。Vision 与非 Vision 对端/内层不同，二者比值**不代表** raw 切换净收益。
- Direct UDP：SOCKS5 UDP ASSOCIATE，每流一组稳定端口，1,200 B 负载（不计封装），每流一个 outstanding；校验数据及报文边界。TUN：独立 Python IPv4 peer → SDK borrowed packet I/O → TCP lwIP 或共用 TUN UDP codec/association（**UDP 不经过 lwIP PCB**）→ Direct；同轮跨流发一个 1,200 B 包再收齐，TCP 实际 SYN / ACK，延迟逐流从每个包提交计到其对应 echo 完整到达；会含同轮其它流的排队及解析。TUN 延迟取同矩阵独立 5 次补测（90 条；补测时机器更忙，不与吞吐 pass 推导每包耗时）。一次早期补测在同时预热 64 个 UDP 关联时丢回复并超时；最终改为逐关联预热，正式计时仍为 64 并发，补测完整通过。该路径含测试管道和 host 同步 API 的开销，不等于原生 utun/FD。
- DNS：先通过同一公共监听向本地 UDP 上游查询一次，后续请求改 ID，检查答案与 TTL，断言上游次数不再增加；单 A 记录、无 EDNS/Hosts/Fake-IP。DNS 单 listener，1/2/4 workers 不表示响应处理分片。
- 单/8/64 并发均复用预热流量；每个 workload 的字节与操作数稳定、JSONL 显式给出。吞吐按**单方向应用字节**（回传相同字节不再加一遍），DNS 报 requests/s；因此计数的分子包含 echo 双向。CPU 为 benchmark **宿主进程** `getrusage` 用户+内核时间，归一到每 MiB，不含 Python 客户/echo 或 Go 对端；RSS 为进程历史 `ru_maxrss`，budget peak 是引擎的逻辑高水位（不是 RSS，含未触页分配，不含部分库内存）。两者含预热/配置常驻；每格新进程。为容纳 64 流 Vision，宿主配置 128 MiB 引擎预算、每 worker 8,192 个资源上限，不宣称默认 16 MiB 也可跑同样负载。
- Darwin 捕获进程在 `libSystem` 的 `malloc/calloc/realloc/posix_memalign`、`read/recv*`、`write/send*`、`readv/writev`、`memcpy/memmove` 动态调用。读包含空转/EAGAIN，没计 kqueue、STDIO 私有调用或未绑定符号，**不是全量 syscall、实际 heap 分配或所有复制**；计数打开时不用其 CPU/吞吐做比较。实际内核 I/O/事件调用另在 Linux 用 `strace` 抽查。macOS 的两个拷贝符号指向同一实现地址时 dyld 会合并观察，**只能看合计**，不可据 `memcpy=0` 或全部落在 `memmove` 推定没有复制或全是压缩搬移。下文另外按实现核对关键阶段的最低复制量。

### 吞吐矩阵（中位数）

每个格内 `1 / 2 / 4 workers`；除 DNS（千请求/s）外单位 MiB/s。全量指标的中位数、最小、最大由 `summarize.py` 输出。

| 工作负载 | 1 流 | 8 流 | 64 流 |
| --- | --- | --- | --- |
| TCP Direct | 654.8 / 665.0 / 655.3 | 664.0 / 634.7 / 640.5 | 614.7 / 608.8 / 600.2 |
| UDP Direct | 30.6 / 35.0 / 34.3 | 56.8 / 50.3 / 49.4 | 52.5 / 48.3 / 48.8 |
| SS AEAD | 447.1 / 449.3 / 445.1 | 558.9 / 584.8 / 607.9 | 538.4 / 608.2 / 627.8 |
| SS2022 | 466.0 / 460.0 / 465.6 | 574.7 / 620.7 / 683.3 | 630.6 / 721.3 / 741.5 |
| VLESS+TLS | 409.7 / 411.6 / 401.0 | 482.5 / 531.5 / 576.7 | 488.7 / 566.5 / 612.5 |
| VLESS+TLS+Vision | 401.7 / 415.0 / 401.3 | 305.5 / 312.0 / 322.7 | 284.4 / 297.0 / 298.4 |
| TUN TCP | 15.9 / 15.3 / 15.4 | 23.2 / 21.9 / 21.3 | 21.3 / 21.8 / 21.2 |
| TUN UDP | 25.3 / 25.4 / 25.1 | 40.7 / 38.1 / 36.4 | 47.9 / 45.5 / 41.9 |
| DNS hit（kq/s） | 55.2 / 54.4 / 55.5 | 51.6 / 52.9 / 50.6 | 43.2 / 42.9 / 43.2 |

### 1 worker / 1 流细目

括号为 `min–max`。CPU、分配、读/写调用均以单方向 MiB 为分母；DNS 以 29 B 请求作 MiB 归一，跨协议看时应优先比较 14 次分配/请求。读写统计下方记作 `rx/tx`，不是吞吐方向。加粗的是最有区分度的开销。

| 路径 | MiB/s | RTT p50 / p95（μs） | CPU ms/MiB | RSS / budget peak（MiB） | 分配 / MiB | rx / tx 每 MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| TCP | 655 (384–669) | 33.8 (31–71) / 39.7 (39–83) | 1.03 (0.97–1.40) | 3.22 / 0.65 | 690 (673–693) | 217 / 217 |
| UDP | 30.6 (28.5–35.1) | 33.1 (29–44) / 48.4 (42–53) | 13.90 (12.18–15.20) | 3.22 / 0.75 | 7,864（恒定） | 3,495 / 1,748 |
| SS | 447 (421–451) | 56.0 (55–57) / 65.4 (61–69) | 1.40 (1.39–1.44) | 4.52 / 1.50 | 1,054 (1,052–1,057) | 214 / 228 |
| SS2022 | 466 (443–471) | 56.3 (54–57) / 64.9 (65–66) | 1.32 (1.32–1.33) | 4.58 / 1.52 | 971 (964–974) | 214 / 186 |
| VLESS+TLS | 410 (352–418) | 58.6 (56–59) / 67.0 (63–103) | **1.75** (1.73–1.92) | 5.02 / 0.70 | **2,511** (2,506–2,518) | 222 / 209 |
| Vision | 402 (31–406) | 61.3 (59–110) / 72.0 (68–144) | 1.51 (1.50–1.59) | 5.11 / 0.92 | 1,550 (1,548–1,556) | 244 / 244 |
| TUN TCP | 15.9 (15.3–16.6) | 388 (143–493) / 1,026 (191–2,718) | **26.90** (25.03–28.87) | 3.36 / 0.60 | **9,612**（恒定） | 874 / 874 |
| TUN UDP | 25.3 (22.3–26.2) | 141 (94–312) / 248 (115–1,156) | 21.38 (20.47–23.71) | 3.30 / 0.64 | 6,991（恒定） | 1,748 / 874 |
| DNS hit | 1.53 (1.37–1.54) | 17.8 (16–18) / 26.8 (20–28) | 313 (313–353) | 3.30 / 0.71 | **506,209**（恒定） | 72,316 / 36,158 |

按 1w/1 流另一个计数 pass 观察到的 **`memcpy+memmove` B / 单方向应用 B**（含头部、元数据、测试宿主 emit 复制，不计内联及内核复制）：Direct TCP **2.003**，Direct UDP **2.738**，SS/SS2022 **3.014/3.010**，VLESS+TLS/Vision **10.016/7.013**，TUN TCP/UDP **11.419/8.045**，DNS **106.656**（29 B 请求作分母，主要是固定成本，不是网络扩大率）。这九个数在各自五轮中不变。整个 Darwin 矩阵未观测到 `readv/writev`（合计计数 0；测试不走 native TUN FD，UDP 的 `sendmsg` 每次只有一个 slice）。

4w / 64 流对比：TCP 600 MiB/s (564–630)，p95 5.66 ms，分配 671/MiB；VLESS+TLS 613 MiB/s (587–637)，p95 6.65 ms、CPU 3.69 ms/MiB、2,492 分配/MiB、RSS/budget 14.91/6.67 MiB；Vision 298 MiB/s (279–316)，p95 7.72 ms、CPU 3.15 ms/MiB、RSS/budget 18.70/20.57 MiB。UDP 分配仍恰好 9 次/往返；TUN UDP 跨 owner 的分配由 8 涨至 9.5 次/往返（6,991→8,301/MiB），CPU 21.4→36.1 ms/MiB。TUN TCP/UDP 4w/64 流补测 p95 中位 25.03/9.21 ms（20.15–41.13 / 6.84–23.27），包含管道与 fixture 排队。DNS 1.20 MiB/s (1.18–1.20)，约 43.2 kq/s，p95 2.89 ms、13.66 次分配/请求。并发延迟包含客户端线程竞争，不能作为单独的核心调度 SLA。

## 热点与复制账本

`sample` 采样间隔 1 ms，每路独立跑长一些的负载。等 socket/管道/cond 占多数，栈样本用于定位而非精确 CPU 百分比。基线/原型逐路径核对预算、借用与 stop/cancel，不用绕开保护策略的 syscall 做生产推荐。

| 边界 | 观测及依据 |
| --- | --- |
| TCP / buffer | `src/runtime/memory/buffer.c:79,116,132,150`：预算 CAS、allocator、publication/refcount；不是每次接力都拷贝。`src/transport/socket/tcp.c:155,179,361–384` 直接接收到内存、异步单片 retain，`src/flow/tcp/relay.c:130` 转交 slice。Direct 栈 top 有 104 个 `write`、56 个 `read` 样本，常见 `uv_async`/relay 回调。实际 SDK SOCKS5 并非零复制：`src/adapters/inbound/proxy/server.c:617–630` 仍把已连接客户字节拷入解析区，`server.c:524–531` 再拷出 owned buffer，正是计数里的约 2 B/B。 |
| UDP / association | `src/transport/socket/udp.c:107–150,188–224,277` 每次 alloc 回调给 64 KiB，连 EAGAIN 也可能配一次；分配容量不是复制字节。`src/flow/udp/association.c:144,610,814,1146–1207` 扫 association/mapping、创建队列节点；`src/adapters/inbound/proxy/udp.c:74–91,132` 入向 slice 不复制，回复拼头必复制一次 payload（≥1 B/B，仅此处）。`src/core/io/channel.c:62–75` 顺序调用接受前缀，不是 native batch。样本常见 `recvmsg/sendmsg`、association 回调与时间戳；没有把查表时间证实为这组流量的主项。 |
| SS / record filter | `src/transport/stream/filter.c:148–158,265–293,352` RX 把 wire 拷进连续区，每 wire 字节至少一次；仅尾部不足时搬移剩余，不能把每次拼接算成 `memmove`。`src/adapters/outbound/shadowsocks/stream.c:19,25,76–86,119–125` seal/open 写到新 buffer，是必需的变换，不等价额外 memcpy；AES-GCM 在 SS/2022 采样中实际出现 ARMv8 内核（解密 15/17 样本）。BLAKE3 当前构建走 portable（`cmake/SolarisDependencies.cmake:219–223`），AES SS2022 TCP 主要在派生而非每个固定记录调用它，不能套大文件哈希吞吐。 |
| VLESS / TLS / Vision | `src/adapters/outbound/vless/stream.c:50–67` 纯 payload encode 多复制一次；RX 先走 shared filter 再复制一次。`src/transport/tls/tls.c:346–404,432–465,534–567` BIO read/write、SSL read/write、raw 交接后非 pending 字节仍会复制；真实 TLS 栈可见 `_platform_memmove` 23 样本、AES 汇编 35 样本。Vision 采样实见 `read_raw_data`（`tls.c:447,456,463`）；`src/adapters/outbound/vless/vision/codec.c:77,91,115,131` padding 结束后仍复制，`src/adapters/outbound/vless/vision/tls.c:39` ServerHello 解析另有有界缓冲，不能在 raw 交接前跳过验证。 |
| 其他 record codec / HTTP/2 | **源码检查，不是负载归因。** Trojan TCP 的 `src/adapters/outbound/trojan/codec.c:60,65` 与 VLESS 同类；AnyTLS 的 `src/adapters/outbound/anytls/session.c:74,132`、`padding.c:89–95` 需要组帧，`src/transport/session/pool.c:191–192` 懒压缩。naive `src/adapters/outbound/naive/protocol.c:111–157` padding 前后可区分，`src/transport/http2/client.c:223–230,261,305–307,366,485` nghttp2 回调数据进有界块、provider 拷入 frame、mem_send 输出存活期短而复制；没有 DoH/naive HTTP/2 profile，不建议修改 nghttp2 私有 API。 |
| TUN / lwIP | SDK 外部线程每包 `uv_*init`, post, wait, destroy（`src/runtime/config/sources.c:372–405`）；样本有 cond/wake、`_platform_memmove` 23 样本、TCP checksum 6 样本。TCP 字节账本：`src/stack/tun/lwip/stack.c:125–140,255–257,334–343,464–471` host IP→pbuf、pbuf→owned stream buffer、`TCP_WRITE_FLAG_COPY`、链→连续出包；往返至少 4 B 用户态 payload memcpy/B（不含首部、重发、stdio/内核）。UDP `src/adapters/inbound/tun/inbound.c:527–543,199–205` 入向 payload copy + `src/codec/ip/packet.c:139–155` 回包重建至少 2 B/B；UDP 不经过 TCP bridge。跨 owner 的 TCP bridge 优先 retain（`src/transport/stream/bridge.c:236–244`），只有借用 view 上下文时需要建 owned buffer。 |
| DNS / 路由 | hit 仍经 `src/dns/cache/cache.c:259–289`：find + TTL 重写的完整 RR 临时数组 + 序列化；`src/dns/service/service.c:728–740` 立即 parse 成 wire，再由 listener 渲染（`src/dns/listener/listener.c:331–343,427`）。看见发送 syscall ≫ cache 函数样本不足以证明 cache 无优化空间。route job `src/policy/route/job.c:225–231,319` 每新流/首个 UDP 计划分配，稳态基本没命中采样；`src/policy/route/index.c:144–211` 已用无分配域名哈希/flat CIDR trie/residual 剪枝。既有 Debug 微基准 5 次、规则 10→100,000：domain miss 中位 232→190 ns（min–max 210–582 / 158–249），CIDR miss 16.5→16.4 ns（11.1–19.5 / 14.6–21.1）。该 miss 只触及很短路径，不能推广到 residual、多规则命中或真实新建流。 |

## 同进程微基准与丢弃原型

`experiments.c` 留作可复现基准，不是候选生产代码。A/B 的中位数与 min–max（ns/次，两个 gather 测试分别是 4 块或 1 datagram；另外每行单位见下）：

| 实验 | A → B（中位 [min–max]） | 与耗时无关的证据和限制 |
| --- | --- | --- |
| buffer cache，1,200 B / 64 KiB | 44 [40–123] → 16 [15–24] / 198 [181–268] → 34 [20–47] | 各 131,072 → 0 次底层 malloc；分别留下 **78.5 KiB / 4.00 MiB**（64 块）；仍付预算、对象头、refcount，单 owner 热复用，内核写入整块未计。 |
| 1,200 B 整片复制 vs retain+slice | 59 [52–119] → 10 [10–13] | 10⁶ 次分配、1.2 GB memcpy → 0；要求原字节不变，异步下可能滞留整个大 backing，不能外推到 AEAD。 |
| `write` ×4 vs `writev` ×1，AF_UNIX stream | 2,918 [2,613–4,389] → 1,485 [1,456–2,276] | 每轮 4→1 发送、1 接收。同一时刻已经有四个待发 slice，不含排队等待、真实 TCP/libuv ack。 |
| header/payload memcpy+`write` vs 单 `writev`，AF_UNIX datagram | 1,088 [995–1,792] → 1,273 [1,116–2,816] | 同样 1 写/1 读，少 1,200 B 拷贝但配向量更慢；不建议单为 SOCKS5 UDP 头引入新通用 ABI。 |
| packet checksum 16-bit 累加 → portable 宽累加 | 112 [102–173] → 26 [25–50] | 固定约 1,200 B、覆盖奇数长度/未对齐，校验结果逐长度相同；无需手写向量。孤立约 4× 不是完整 TUN 加速。 |

**端到端 throwaway 原型**（临时重编对象、替换基准宿主加载的库；不交付，亦未改 `src/`）：

1. **已完成 SOCKS5 握手、无待排空 prefix**：不进入解析区，将已 publish 的独占读回调 payload retain 后仍走同一 deferred callback。1w/1 流，观察到 `copy+move` **2.003→0.003 B/B**、分配 **693→563/MiB**（配对 −18.85%，−19.39% 至 −18.52%）；8/64 流均少约 19%。没有插桩时，吞吐配对中位（1/8/64 流）+1.4%/+2.8%/−7.2%，min–max 分别 −84% 至 +5%、−3% 至 +4%、−27% 至 +9%；宿主 CPU 中位 −2.9%/−4.0%/−2.9%，只有 8 流 5 对都下降（−7.0% 至 −1.5%）。收益主要是复制/分配不是稳定墙钟。
2. **VLESS/Vision TX**：无 padding、完整 buffer 的 encode retain 后传 carrier，部分 slice 不变。1w/1 流：VLESS 2,492→2,362 次分配/MiB（配对 −5.27%，−5.49% 至 −4.87%）；Vision 1,561→1,417（−9.30%，−10.74% 至 −8.75%）；8/64 流也一致少约 5%/9–10%。语义上省一个命中时的 payload memcpy。墙钟配对中位（1/8/64 流）VLESS −0.7%/+1.8%/−1.7%，Vision −7.7%/+5.5%/−1.3%，范围跨零且背景负载不均；没有稳定 CPU 加速。
3. **TUN portable checksum**：在 `packet.c:6–12` 用宽累加（保留伪首部初值），不动 lwIP。5 对 1w/1 流 TUN TCP/UDP，CPU 配对中位 −0.6%/−0.7%（−17.3% 至 +26.5% / −10.5% 至 +11.9%）；吞吐 +21.2%/+5.9%（−7.1% 至 +95.5% / −35.9% 至 +34.0%）。8/64 流方向不一致。整条路径无可靠收益，不以孤立 4× 立项。

## 十项决策

| 技术 | 现状 → 适用点（及预期） | 复杂度和裁决 |
| --- | --- | --- |
| 1. In-place | `src/runtime/memory/buffer.c:171–183` 只允许 unique/unpublished；`src/codec/ip/packet.c:100–125` 已原地 tuple/checksum 改写，system backend 仍复制借用输入至 scratch（`src/stack/tun/system/stack.c:351–354`）。SS `stream.c:76–86,119–125` 用独立输出；重叠且带 tag/padding 的空间、鉴权失败时状态/明文回滚未验证。 | 已有可安全使用的模式。TUN 构包一次完成可小改；**不值得**普遍改用可变缓冲，AEAD in-place **以后**才考虑（只限该库承诺的精确 alias + 自有 scratch）。不能按 refcount=1 猜测可改。 |
| 2. SoA | `src/policy/route/internal.h:14–60` 将域名字符串/dup、CIDR arrays、residual 按用途分开（节点内部仍 AoS）。路由和关联热点候选 `src/policy/route/index.c:144–211`、`src/flow/udp/association.c:144,610`。后者链扫大表应优先改算法，分列无法消除 O(n)、也不利于拿到整个条目。 | **不值得**整体换布局。先做 64/512/1,024 高 cardinality PPS 对照，确认扫表之后才考虑紧凑 key/index（不改语义，需测 x86/ARM 缓存）。 |
| 3. Ring buffer | `src/runtime/engine/engine.c:534,787`、`src/runtime/executor/executor.c:335–336,469–471`、`src/observe/log/service.c:91–95` 已用有界 ring；`src/platform/tun/wintun.c:50–74` 使用平台 ring。filter/session 的 `memmove` 只在 tail 不足时发生（`filter.c:155`, `pool.c:191`）。UDP per-association FIFO 在 `association.c:814,1146,1205`，小 bulk ring 或许少分配。 | filter/session **不值得**先环化；会把连续 codec 变成跨 wrap iovec/二次复制。UDP **以后**：有拥塞队列深度证据再试小环，不能为每空闲关联预付 64 槽或替换 stop 预留完成链。 |
| 4. Buffer pool | `tcp.c:155`/`udp.c:107` 新分配每次读取；没发现通用 payload recycle，已有 lwIP scratch/有界接收区不等同于池。UDP 每往返 9 alloc，其中典型 4 次 RX alloc 回调含 2 次空读；若只回收这类块，可去掉最多 4/9 底层分配。 | **现在做小实验**：限定 UDP RX 一个 size class、cap/回退、owner 可观测；空缓存也占预算；跨 owner 最终 release 需可撤销的 owner 回收或直接 free。64×64 KiB 不适合作默认/worker。ASan 要能发现池内 UAF，先测 4–8 槽，不动所有缓冲。 |
| 5. Memory pool | `src/config/image/memory.c:5–34` arena 批量销毁但每元素 allocate；`src/stack/tun/lwip/port/lwipopts.h:48` memp 按预算 allocator，不是固定 slab；scope 有预留完成节点，不等同普通对象池。候选 `association.c:1146` packet nodes、`tcp.c:375`/`udp.c:202` I/O requests。 | **以后**：不用通用 malloc replacement；先做单类型 owner freelist 估算 −1 分配/操作，核对对齐（`src/runtime/memory/alignment.h:9–18`）、失败注入、取消与延迟完成。无就绪队列/重用证据时不值得。 |
| 6. Zero copy | 已有 `solaris_slice_t`（`src/contracts/io/buffer.h:35–39`）、Direct TCP retain 以及 SOCKS UDP 入向 slice。先做上表 SOCKS5/VLESS/Vision 整 buffer，评估 Trojan/naive identity 分支；TLS 下层 raw（`tls.c:432–465`）只有未喂入、没有 SSL pending 才可透传。TUN pbuf 无复制会把最后 ACK/重传与宿主借用绑定。 | **现在做**窄范围 immutable pass-through；不是 kernel zero-copy。`splice/sendfile/MSG_ZEROCOPY` / TLS offload/Wintun 跨域 **不值得**：会引入操作系统特有的所有权/电平/补齐路径，EAGAIN/half-close 和预算难于验证。 |
| 7. Pointer tagging | 未发现数据面 pointer tag。`src/policy/route/internal.h:6–23` 使用显式 flags/index/sentinel；`src/runtime/memory/buffer.c:15–27` 的对齐/引用头不等于可用 tag。即使能压缩少数指针，TCP/UDP 的实测主要仍在 syscall、分配和复制。 | **不值得**。会把生命周期/FFI 与地址位、MSVC、arm64e PAC/ABI、ASan/HWASan 绑死；传指针的热路径没有已经证明的收益。 |
| 8. Scatter/gather / batch | `src/platform/tun/posix.c:50–60` 已用 `writev` 发送 AF 前缀 + 包；libuv 可合并 TCP 队列，但 Solaris `tcp.c:381–382`/`udp.c:211–212` 当前单片；`udp.c:277` 未开 `UV_UDP_RECVMMSG`。Linux 试验已就绪 4 包可将 TX/RX 由 4+4→1+1，GSO 只缩发送端。 | **以后（仅有排队证据时）**。收包 slab 与借用 slice、`UV_UDP_MMSG_CHUNK/FREE`，sendmmsg 部分接受、per-destination/GSO MTU、socket policy、零长数据报、callback 顺序须守原契约。Windows 通过 libuv/WSABUF 能力，不模拟 `mmsg`；小包即时默认行为不加延时。先做 native TCP 已有 backlog 或 Linux UDP 饱和测试，单包前缀替换本次不值得。 |
| 9. SIMD | 动态 AES 汇编已在本机采样；BoringSSL 的 MSVC 配置无 asm（`cmake/SolarisDependencies.cmake` 中 `OPENSSL_NO_ASM`）。`src/codec/ip/packet.c:6–29` 宽字 portable 原型比自写 ARM NEON/x86 SSE/AVX 更容易；lwIP checksum 是另一实现。 | **不值得**当前自写 SIMD。宽字小改仅在真实包源 profile 显著时再做，校验 odd 尾、未对齐、IPv6 pseudoheader/分片边界；需 x86/ARM/Windows 和 ASan/UBSan。不可由 M5 推定 MSVC crypto 瓶颈。 |
| 10. Tagged union | `src/contracts/dns/wire.h:47–60` `kind + union`；`src/contracts/module/config.h:21` 也有 typed config union。`src/contracts/io/address.h:9–15` IP/name 同时占空间，union 仅省小段、最大成员仍决定 footprint；packet metadata 如采用热字段/冷域名分离需另行验证。 | **不值得**用 tag/union 替代多态 vtable（破坏模块隔离）。新的互斥内部对象自然用 tagged union，显式判别、初始化活跃成员、无 pointer bit 或 UB；DNS 的大 SOA union 不会凭改 tag 解决热 A 记录开销。 |

## 排期（最多六项，不引入兼容层）

| 顺序 | 变化、预期、成本 | 验证门槛 |
| --- | --- | --- |
| 1 | **在统一物理 TCP socket 策略验证 `TCP_NODELAY`。** Linux A/B 见下，macOS 无大幅同类现象；先用交互负载和持续流拆开验收，合适才改变默认。两处 owner 上的 native option，无协议旁路、小改。 | accepted/connect 都覆盖、不能覆盖宿主显式策略；Linux/macOS/Windows 的真实 RTT、连接策略/失败回退/半关闭，1 KiB RTT 与 64 KiB 交互及充分流水线，验证 PPS、CPU、面向带宽场景的包数上限。 |
| 2 | **复用已连接 SOCKS5 入向和 VLESS/Vision TX 的完整 immutable buffer。** 分开合并两个可测小改（−2 B/B 和约 −19% 分配；另两分支 −5%/−9–10% 分配），不改 stream 接口、不保证 MiB/s。Trojan/naive 仅在相同契约成立后独立做。 | SOCKS、`vless_*`、TLS raw 和失败分配/取消/半关闭/stop 合约，5+ 次 AB/BA；保持首包和 handshake/parser/半关闭顺序、read pause，检查 partial slice 和 backing 保活。 |
| 3 | **批量提交 SDK packet I/O 已到达的包。** 将同一 source/generation 的 K 个借用包放一次 owner admission，不让借用越过返回；K=8 理论 8→1 次 post/wait/锁对，复制不变。Windows/Apple/Linux 共用 owner 策略；中等成本，无兼容 shim。 | 原生 FD 与公共 packet I/O 分测，1/8/64 流、ACK/backpressure/reload/stop 竞争，测每包 post/wake 和 CPU、p95；低负载 K=1 不等批，且 batch 上限不能绕过工作与内存预算。 |
| 4 | **DNS cache hit 去掉一份临时 RR 数组/一轮重解析。** 先只做 owner 同步的少量 RR，有界 scratch 或 encoder 直接读不可变 RR 并覆写 TTL；结构性复用至少目标 −1 alloc/请求（当前约 14），不要在共享响应上原地改 ID。中等成本。 | `dns_cache/wire/listener/lookup`，CNAME/负缓存/EDNS/大小写/截断/opaque compression/TTL/过期及取消。多记录和 stale 同跑，确认 budget/栈空间、仅一次上游请求、实际分配下降。 |
| 5 | **UDP RX 有界复用小池**（只做 per-owner 对照后合并）。先验证能覆盖空读与回调释放，分配上界 −4/往返、64 KiB 槽和预算高水位并报；若无稳定 CPU 或 RSS 超过上限则不落地。中等成本。 | 64/512 associations、包长 0/1,200/接近协议上限，IPv4/IPv6、送收并发、压满预算与 stop；TSan/ASan 下跨 worker 归还、generation、EAGAIN 不丢有效包。 |
| 6 | **仅为已有 backlog 做 native gather/mmsg。** 先量直接通道提交时真实队列深度及批大小；实验的 4→1 不代表目前 1 包/每 lane 会有效。如无吞吐饱和证据，不启用 GSO/新队列。中到高成本，局限物理 socket backend。 | Linux strace、应用 PPS 与 CPU、丢包/延迟、混目的地址/MTU/部分发送；macOS/Windows 独立验证，保持 accepted prefix/逐请求实际完成。 |

旁路小修：`src/codec/ip/packet.c:149–153` 新建 UDP 包立即对自己走 `solaris_ip_rewrite` 又 parse 一次；可在已知字段上直接完成地址、长度与校验（目标少一次解析，不承诺墙钟）。`src/runtime/executor/executor.c:259–273` 已去重 completion，但同 owner pump 仍可能多次 `uv_async_send`；只先统计 empty→nonempty、loop 内和跨 owner 的唤醒，避免破坏 deferred 顺序/stop 公平。若连接建立率而非字节吞吐成为问题，单列 route job/索引及观测对象分配测量，不根据此次暖流结果重新布局。

## 平台补充及未覆盖项

Linux aarch64 Lima VM（Ubuntu、7.3.0-9、GCC 15.3），用同一公开 SDK 宿主完成默认五种工作负载的 1/2/4 workers × 1/8/64 流 × 5 次，共 225 格次；未在 VM 再建 Go 对端。该轮宿主与 VM 其他任务同机高噪声，只作可运行验证，不跨 macOS/VM 比较。1w/1 流 UDP/TUN TCP/TUN UDP 中位 17.0/7.3/9.7 MiB/s（1.1–19.3 / 0.6–9.1 / 3.5–13.0）；DNS 33.6 (3.8–35.1) kq/s。Linux `ru_maxrss` 可带入 launcher 水位（本轮多个相邻进程同为 58.3 MiB），不据它比较核心内存。

- **TCP_NODELAY：另一个丢弃原型。** 原路径没有设置，临时在 `src/transport/socket/tcp.c:217` 成功 connect、`:556` 成功 accept 两处调用 `uv_tcp_nodelay`（不改保护/绑定）。Linux 1w/1、8、64 流的 TCP Direct、5 对 AB/BA：1.48 [1.45–1.49] → **201 [173–259]**、11.70 [11.56–11.81] → 293 [230–373]、91.95 [88.84–92.62] → 201 [123–383] MiB/s。单流 64 KiB bulk echo 约 42 ms/块 → 0.31 ms/块，与 Nagle 配合 delayed ACK 的典型尾延迟一致（未量 ACK 定时器）；1 KiB RTT p50 104→131 μs，没有小包 RTT 获益。64 流总 CPU 中位反而 91→140 ms，相同字节更密集地提交。macOS 同变体 5 对（1/8/64 流）吞吐中位变动 +4.8%/+14.6%/−19.6%，各格 min–max 均跨零。不是无条件打开的依据；验证非 loopback、拥塞及不同读写尺寸。
- **Linux mmsg / GSO：真实 syscall，非 Solaris 接线。** `experiments.c` 用 AF_INET loopback、固定 4×1,200 B、都已排队。9 对 `write+read` 4+4 → `sendmmsg+recvmmsg` 1+1，中位 16.58 [10.40–37.76] → 11.88 [8.39–24.74] μs/批（配对约 −21%）；GSO `UDP_SEGMENT` 4+4 → 1+4，不开 GRO，14.23 [10.45–33.11] → 8.95 [6.25–22.05] μs/批（配对约 −33%）。GSO 已有连续、等长/同目的数据，未把组包代价量进去。没有证据说明现有 association 在小 RTT 或分散 socket 上能凑到四包，不把结果乘到生产 PPS。
- **Linux 实际 syscall 抽查。** `strace -f -c -e trace=read,readv,write,writev,%network,epoll_wait,epoll_pwait -o trace.txt "$H" "$@"` 包进单独的宿主脚本，然后 `relay.py ./trace-host --cases udp --workers 1 --flows 1 --repeats 5`（输出文件按 PID 区分）。每进程 2,048 个计时 echo + 1 暖包 + 128 延迟包，另含启动/关闭：`recvmsg` 8,708（错误/空转 4,354）、`sendmsg` 4,354、`epoll_pwait` 6,554 [6,552–6,554]。仅所列 syscall 中位 **21,852 [21,850–21,852]**，约 **8,771/MiB**（按 2,177 × 1,200 B 归一）；剔除非网络调用后的主要两项合计 **5,243/MiB**，符合 Darwin 的 4 读 + 2 写/echo。`strace` 扰动时间，不取该轮吞吐。`perf stat -e instructions,cycles true` 受 VM `perf_event_paranoid=4` 限制，未测 PMU 指令数。

未测 Windows/MSVC/Wintun、Apple NE 真机、x86/ARM SIMD 对比、公网 RTT/丢包、TLS/route 冷启动、真实 TUN FD、DoH/naive/AnyTLS/Trojan 的完整吞吐，也未测设备能耗。保留 `tests/bench/` 的公开宿主、运行驱动/汇总、计数与同进程实验；丢弃单独编译的本地原型与构建、测量产物。

## 实施结果

以 `8f23608` 为 A；每个 B 仅包含相应候选核心改动（SOCKS5 与 VLESS/Vision 分开测）。同机 RelWithDebInfo、公开 SDK host、每格 5 对 AB/BA，括号为 min–max；仍与其他任务共享主机，计数 pass 不用于比较墙钟。命令同「复现」，另加 `--compare-host "$B" --workers 1 --flows 1,8,64 --repeats 5`；以下列出各项 `--cases` / 参数。对统计变化不稳定的路径不声称吞吐收益。

### 1. 物理 socket `TCP_NODELAY`：不改变默认

实测候选在 `src/transport/socket/tcp.c:289` 出站每次 native attempt 创建/绑定后、宿主策略前设默认值，在 `:556` 成功 accept 后设同一默认值；连接完成时没有第二次写，测试了宿主通过 duplicate 显式关闭该选项后，建连和失败回退不会把它重新打开。macOS/Linux 验证策略、连接失败/候选切换及半关闭。用 `--cases tcp,tcp-bulk` 区分 64 KiB 请求/回显和连续发送（独立接收线程验证回显）；长流 `--cases tcp-bulk --scale 8` 每个单/8 流格 64 MiB。

| 1 worker / 1 流 | macOS A → B | Linux A → B |
| --- | ---: | ---: |
| 1 KiB RTT p50（μs） | 51 (49–79) → 76 (49–96) | 53 (44–198) → 48 (40–51) |
| 1 KiB RTT p95（μs） | 97 (61–140) → 82 (64–126) | 122 (77–2460) → 66 (55–210) |
| 64 KiB 请求/回显（MiB/s） | 386 (277–402) → 385 (243–398) | 1.48 (1.43–1.53) → 162 (72–263) |
| 连续流（MiB/s；Linux `--scale 8`） | 689 (499–844) → 602 (499–1110) | 93 (79–226) → 76 (54–254) |
| 连续流宿主 CPU（ms，同格同字节） | 11.3 (9.1–15.4) → 13.0 (7.1–14.6) | 464 (202–521) → 585 (225–723) |

Linux 64 KiB 单流配对 **48–172×**；8 流 11.7 (11.4–11.7) → 126 (39.9–201) MiB/s。持续流另一次 5 对 `--scale 8 --loopback-packets`：单/8 流吞吐配对中位 −16%/−21%（各 4/5 对退化），宿主 CPU 比值 1.36/1.35×。同期 `/proc/net/dev` loopback TX 每 MiB **196 (165–302) → 315 (258–365)**、**295 (226–343) → 417 (378–469)**，每对均增；PPS 中位单/8 流 46/44 → 51/50 kpps。这个接口计数含两段 TCP、ACK 和 VM 上其他 loopback 流量，不是逐 socket 的包数；macOS 计数 pass 仅见宿主单流读/写调用各 198→204/MiB（连续流），不能当作 PPS。短流持续传输的另一轮波动方向不同；Linux 64 流初轮在预热时一对超时，不拿不完整的格作结论。Linux 明确改善 64 KiB 交互，但持续带宽场景包数和 CPU 代价过高；**未过默认开关的门槛，不提交 socket 默认改动**。保留连续流 fixture 和同进程测试 peer 的 FD 复用防误判（`tests/contracts/transport/socket_policy_io.c:321`）。MinGW x64 裁剪构建编译了候选；未测 MSVC 或 Windows RTT。

#### 复测：`TCP_NODELAY` + 同轮聚写

A 为 `cdad7cb`，B 为两处 `TCP_NODELAY` 默认值和聚写候选。出站在宿主策略前设置；不在 connect 后重复写。物理 TCP 在 owner 的 poll 后最多 gather 64 个 slice / 256 KiB，不计时等包；短写先完成已写完的前缀，再用 libuv 等待队首剩余数据可写，然后聚合后续请求。超过聚写上限的单次请求仍可单独发送。relay 原先每方向只允许一笔未完成写入；改为在目标的请求数/字节背压范围内连续提交，并让稳态 SOCKS5 原样传递同轮 native read。桥接仍串行。没有设置 `TCP_NOTSENT_LOWAT`。

同机 `RelWithDebInfo`、公开 SDK host、`--compare-host --workers 1 --flows 1,8 --repeats 5`，所有计时均持宿主 `/tmp/solaris-bench.lock`。Linux Lima arm64 的 `tcp-bulk` 使用 `--scale 8`（64 MiB/格）、`--loopback-packets`；其余 scale 1，SS/VLESS 对端为 sing-box v1.12.12。表中 A → B 为中位数 [min–max]。

| 负载 / 流数 | Linux MiB/s | macOS MiB/s |
| --- | ---: | ---: |
| `tcp` / 1 | 1.49 [1.47–1.51] → 287 [182–367] | 287 [213–344] → 454 [293–527] |
| `tcp` / 8 | 11.8 [11.8–12.0] → 641 [560–866] | 359 [334–392] → 833 [776–943] |
| `tcp-bulk` / 1 | 289 [273–383] → 934 [331–1080] | 538 [372–601] → 1220 [1000–1410] |
| `tcp-bulk` / 8 | 230 [214–330] → 424 [246–563] | 554 [529–671] → 687 [671–726] |
| `ss` / 1 | 1.48 [1.47–1.49] → 154 [124–162] | 185 [129–215] → 189 [138–204] |
| `ss` / 8 | 11.7 [11.6–12.0] → 286 [141–299] | 314 [286–333] → 361 [334–370] |
| `vless-tls` / 1 | 1.49 [1.48–1.51] → 124 [118–192] | 171 [166–174] → 177 [167–185] |
| `vless-tls` / 8 | 11.8 [11.7–11.9] → 241 [157–273] | 252 [178–290] → 315 [273–341] |

| `tcp-bulk` / 流数 | Linux 宿主 CPU ms/MiB | Linux loopback TX/MiB | macOS 宿主 CPU ms/MiB |
| --- | ---: | ---: | ---: |
| 1 | 2.77 [2.55–3.25] → 1.03 [0.88–2.57] | 161 [141–170] → 109 [108–113] | 1.78 [1.62–2.41] → 0.75 [0.65–0.80] |
| 8 | 3.32 [2.14–3.65] → 2.16 [1.59–3.37] | 180 [153–191] → 115 [112–120] | 1.56 [1.35–1.66] → 1.04 [0.98–1.07] |

Linux 64 KiB 回显配对中位 **192× / 54.5×**（120–250× / 47.2–73.3×）；持续流吞吐 **+184% / +56%**、CPU/MiB **−66% / −25%**、TX/MiB **−31% / −36%**，满足 Direct 门槛。loopback 计数取 `/proc/net/dev`，含双向 ACK 和其它 `lo` 流量，不是逐 socket 计数。SS、VLESS 的回显通过完整性检查，但其 TX/MiB 配对中位仍分别增加 29%/20% 和 34%/15%，8 流 SS 的 CPU/MiB 配对中位为 +6.7%；不把 Direct 的收益外推到加密链路。macOS 吞吐和 CPU/MiB 无退化；单流 VLESS 1 KiB p95 182 [167–199] → 195 [178–261] μs，未证明小包延迟普遍改善。

macOS 全量 151/151，ASan/UBSan 相关合约 5/5，MinGW x64 裁剪版链接通过。Linux 非 root 全量未过门槛：`proxy_inbound_contract` 的 curl 证书验证及 `socks5_interop_contract` 的 `localhost` 到仅 IPv6 UDP 控制连接均在 A 原样复现；TProxy 特权测试按预期跳过。新的聚写、关闭根因、宿主策略和 relay 合约在 Linux 通过。

### 2. 完整 immutable buffer：通过计数门槛

- SOCKS5（`src/adapters/inbound/proxy/server.c:509,632`）：只在连接成功、回复与 prefix 均已排空时保留完整读 buffer，仍由同一 deferred pump 交付，保持 read pause 和 EOF 顺序；取消时释放（`:27`）。握手共包 prefix + 200 KiB 稳态写 + 半关闭合约校验完整顺序。
- VLESS/Vision（`src/adapters/outbound/vless/stream.c:50`、`src/adapters/outbound/vless/vision/codec.c:76`）：完整 identity slice 返回已发布 buffer 的独立引用；partial slice、Vision padding、raw 转换、preface 不变。Vision 合约分别注入 padded/partial 分配失败，并在完整直通时释放输入引用后核对输出仍有效。

| macOS，1 worker / 1 流 | `memcpy+memmove` B/B | 分配 / MiB | MiB/s（不插桩） |
| --- | ---: | ---: | ---: |
| SOCKS5（`tcp`） | 2.0032 → 0.00323 | 672 (662–683) → 549 (538–554) | 235 (124–492) → 231 (184–512) |
| VLESS（`vless-tls`） | 10.016 → 9.016 | 2490 (2478–2560) → 2359 (2344–2368) | 169 (141–335) → 198 (134–339) |
| Vision（`vless-vision`） | 7.013 → 6.012 | 1527 (1523–1552) → 1390 (1386–1391) | 191 (148–316) → 159 (29–225) |

8/64 流分配中位：SOCKS5 670/670 → 543/543，VLESS 2469/2430 → 2336/2306，Vision 1642/1649 → 1497/1508。各格保留 **−2 B/B、约 −19%** / **−5%** / **−9%** 的目标量级。无稳定墙钟退化或加速，选择按分配和复制合并。

### 3. SDK packet I/O 同源批量：通过计数门槛

`include/solaris/config.h:221–239`：以 `solaris_engine_input_packets(engine, listener_id, generation, views, count, &accepted)` 替换单包 API（无 shim），`solaris_packet_view_t` 为指针 + 长度，最多 32 包。`src/runtime/config/sources.c:352–422`：外部线程仅 post/wait 一次；只同步借用，owner 上顺序提交到首个失败，返回状态和精确成功前缀。保留递归、跨 owner、控制线程、每包栈/预算及活动 generation 检查；无为了凑批的等待或包拷贝。测试包括无效中项、同步 emit 背压、同 owner 重入、旧/重建 generation、与 commit/stop 竞争及 stop 后拒绝。原生 FD `src/platform/tun/posix.c:83–106` 已在 poll owner 每 wake 直接读/交付至多 32 包，仅用一个预算内 MTU scratch；再次收集不会省 post，反会占多块内存，因此不改。

基准 `--cases tun-tcp,tun-udp --tun-batch 8` 在两边 host 都解析相同的批帧，A 对每个已到达数据包调用旧 API，B 合并；TCP 的 ACK 仍立即单独提交。下表是 macOS 同格 CPU 毫秒（整格）、p95 微秒；K=1 没有聚集延迟。FD 负载另用 `--tun-fd` 走 adopted datagram socketpair，不用 SDK 输入或真实设备。Linux `strace -f -yy -e write,writev` 单独测真实 `eventfd` 写，仅计两个 M 采样帧间发起线程；不是每次 `uv_async_send` 都产生写，不把它误称为调度次数。

| 路径 / 流数 | MiB/s | CPU ms | p95 μs | SDK post/输入包 |
| --- | ---: | ---: | ---: | ---: |
| SDK TCP 1 | 9.24 (7.89–13.1) → 9.73 (7.35–11.3) | 25.4 (18.7–26.8) → 23.6 (21.3–26.7) | 131 (79–201) → 156 (104–224) | 1 → 1 |
| SDK TCP 8 | 12.4 (11.1–15.8) → 15.3 (13.1–18.6) | 25.6 (22.0–26.7) → 16.8 (14.6–18.7) | 675 (520–1050) → 472 (406–766) | 1 → 0.5625 |
| SDK TCP 64 | 14.9 (14.0–17.3) → 17.8 (17.6–18.5) | 99.5 (92.4–103) → 66.6 (64.8–69.5) | 4580 (3720–5190) → 3250 (3110–4150) | 1 → 0.5625 |
| SDK UDP 1 | 15.5 (14.8–21.7) → 15.0 (14.2–22.1) | 18.0 (14.4–19.4) → 18.7 (14.4–19.8) | 99 (61–119) → 113 (54–141) | 1 → 1 |
| SDK UDP 8 | 22.6 (20.9–29.0) → 30.4 (29.4–39.0) | 20.2 (16.0–20.7) → 11.2 (8.7–12.4) | 434 (348–690) → 337 (298–347) | 1 → 0.125 |
| SDK UDP 64 | 27.1 (25.7–27.4) → 45.9 (34.9–49.8) | 79.0 (77.1–80.0) → 37.2 (32.4–41.1) | 2550 (2530–12500) → 1670 (1460–1830) | 1 → 0.125 |

事件计数（Linux，K=8，8 流）：TCP 每输入包 `eventfd` 写 **0.216 (0.167–0.265) → 0.207 (0.160–0.223)**；UDP **0.217 (0.180–0.359) → 0.125 (恒定)**；含 owner 内 deferred 唤醒则为 TCP 0.581→0.524，UDP 0.473→0.250。Linux SDK 吞吐高度受其他负载影响，例如 TCP 8 流 1.01 (0.65–2.52) → 2.04 (0.41–3.63)，UDP 64 流 5.15 (1.28–8.84) → 5.57 (3.05–23.2) MiB/s；post 比例与 macOS 相同。FD 对照两平台均 **0→0 post/包**：macOS 8 流 TCP 5.91 (2.63–9.80) → 6.25 (4.47–9.09)，UDP 15.4 (6.24–23.5) → 21.8 (6.53–25.5) MiB/s；Linux 2.61 (2.00–6.85) → 3.54 (1.77–5.72)、17.7 (2.20–22.0) → 6.63 (2.01–20.6) MiB/s。FD 代码相同，这些波动仅作噪声对照。SDK 单 owner 分配计数不变（TCP 11/UDP 8 次每 1,200 B 往返）；64 流引擎预算峰值 TCP 1.42→1.44、UDP 1.20→1.31 MiB，因同时在途量变化而非批缓冲。

### 4. DNS hit：通过分配门槛

`src/codec/dns/build.c:103–211` 直接从只读 RR 构建新 wire 及对应元数据，在新 buffer 写 ID/问题大小写与 TTL（负缓存 SOA cap、stale=1；OPT 按当前请求重建）。`src/dns/cache/cache.c:272` 无临时 RR 数组；`src/dns/service/service.c:735` 不再解析缓存输出，Hosts CNAME alias 仍按既有逻辑补别名。缓存 eligibility、LRU/stale refresh/取消和监听 truncation 不变；opaque（包括压缩指针）仍不能走 typed cache。合约比较独立重解析的 metadata/offset、截断边界、持有的原消息不变、cache 销毁后输出可用、分配失败预算归还。多记录 CNAME/A 同跑 TTL/过期和 stale，现有 service 合约另测刷新取消。`--cases dns --dns-answers 1`、`--dns-answers 8`，每次都断言同进程上游只收到初次请求。

| macOS，1 worker / 1 流 | 分配/命中 | kq/s | p95 μs | 预算峰值 MiB |
| --- | ---: | ---: | ---: | ---: |
| 1 RR | 14 → 12（每轮相同） | 30.2 (27.8–37.9) → 30.1 (26.7–34.2) | 45.6 (39.4–51.5) → 44.3 (41.4–77.7) | 0.708 → 0.708 |
| 8 RR | 14 → 12（每轮相同） | 12.0 (11.3–15.2) → 12.3 (8.5–17.3) | 111 (96–118) → 104 (90–672) | 0.714 → 0.714 |

8/64 流也降低约 2 次/命中（8 RR：13.61/13.61 → 11.57/11.57）；未声明稳定的吞吐改善。按最大 4096 RR 和 wire 字节上限检查，不增大热点栈缓冲。未纳入旁路 UDP 构包优化。

### 5. 加密流同轮提交

TLS 每次完整取出配对 BIO 的待发字节（最多 32 KiB，含记录开销），最多 8 笔在途写；raw 数据用原 buffer 的 slice，不复制。通用流 filter 直接提交各 codec 生成的 buffer，在途 wire 字节限 256 KiB（单笔超过上限时仍可单发），不拼包、不等待凑批。两层都按明文请求顺序回调；preface、raw 切换及关闭仍是屏障。滤层的 carrier 返回 `EAGAIN` 时保留已编码 buffer，不重复运行有状态的 codec。

A=`5bf1967`，B=本改动。同机 RelWithDebInfo，`relay.py --compare-host`，1 worker、1/8 流、每格 5 对 AB/BA、`--scale 4`；各轮均持宿主 `/tmp/solaris-bench.lock`。SS、SS2022、VLESS+TLS 用 sing-box v1.12.12，Vision 用 Xray 26.10.31 和真实内层 TLS。Linux 另取 `/proc/net/dev` 的 `lo` TX（含两条 TCP 链路、ACK 和其它 loopback 流量，VM 无可用独立网络 namespace）；分配用独立 pass（Linux glibc `LD_PRELOAD`，macOS `--counts`），不取插桩轮的吞吐或 CPU。

下表是每对 B/A 相对变化的中位数（%）。CPU、包数和分配均以单向应用 MiB 归一。

| 负载 / 流数 | Linux 吞吐 | Linux CPU | Linux TX | Linux 分配 | macOS 吞吐 | macOS CPU | macOS 分配 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss` / 1 | −1.0 | −17.0 | −19.8 | −0.4 | +5.2 | −21.5 | −0.4 |
| `ss` / 8 | +12.5 | −4.8 | −22.3 | −1.8 | +12.6 | −15.1 | −0.9 |
| `ss2022` / 1 | −4.3 | −16.7 | −23.2 | −0.01 | −3.2 | −22.9 | +0.25 |
| `ss2022` / 8 | +36.0 | −29.3 | −26.8 | −3.7 | +25.9 | −24.7 | −2.9 |
| `vless-tls` / 1 | −2.3 | −16.6 | −19.7 | −17.1 | −2.0 | −22.3 | −17.8 |
| `vless-tls` / 8 | +29.3 | −20.2 | −23.6 | −16.0 | +41.4 | −27.5 | −17.1 |
| `vless-vision` / 1 | −2.0 | −20.3 | −26.7 | −12.6 | +2.6 | −20.8 | −11.8 |
| `vless-vision` / 8 | −0.7 | −10.4 | −22.3 | −11.3 | +2.3 | −17.9 | −11.6 |
| `tcp` / 1 | +2.3 | −2.0 | 0.0 | 0.0 | +8.5 | −4.7 | 0.0 |
| `tcp` / 8 | −23.7 | +19.1 | 0.0 | +0.006 | −6.1 | −0.8 | 0.0 |

Linux `ss` 1/8 流的 TX/MiB **670 [635–688] → 538 [509–544] / 653 [600–658] → 508 [496–510]**，`vless-tls` **654 [640–658] → 523 [519–527] / 645 [591–649] → 491 [478–494]**；两者 10 对都减少。加密用例均通过 Linux 的配对吞吐、CPU 和分配门槛；`ss` 单流分开取 A/B 分配中位数为 907.7→908.2/MiB（+0.05%，配对 −0.4%），并非可辨识的实质增加。macOS 加密用例无超出噪声的退化。

原矩阵的 8 流 Direct 对照触发 Linux 吞吐/CPU 门槛，原结果不替换。该路径不走任何改动层，Linux 的 TCP/relay/SOCKS5 入站目标文件反汇编一致，包数及分配稳定。等量独立 5 对复测，Linux 纯 A/A 吞吐配对 −7.3% [−12.5%, +24.5%]；Direct A/B 的吞吐和 CPU 配对分别为 −0.3% [−10.7%, +11.9%]、+1.3% [−5.2%, +5.3%]；macOS 为 +0.7% [−4.6%, +4.7%]、−1.4% [−3.9%, −0.8%]。原对照异常未复现，不把它归因为加密层变化，也不改写原门槛结果。

macOS 全量 151/151、ASan/UBSan 相关与协议合约 44/44；MinGW x64 `OPENSSL_NO_ASM=ON` 链接通过。Linux 非 root 的 curl 证书检查和 SOCKS5 IPv6 `localhost` 两个已知环境项仍失败；排除两项复测为 148 通过、1 项 TProxy 特权合约跳过。DoT 对端 EOF 观察一次竞态，单独和全量排除复测均通过。

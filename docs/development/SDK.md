# 当前 C SDK：配置、控制、观测与生命周期

当前配置入口只接受 Solaris Conf v1 `.conf`。`solaris_config_compile_bytes/file` 的函数名保留，但输入格式和预算选项已切换；旧 Solaris Conf 不做自动探测或回退。
完整字段与默认值见 [原生配置规范](CONFIGURATION_AND_SDK.md)，验证状态见 [开发计划](DEVELOPMENT_PLAN.md)。

## 构建与使用

需要 CMake 3.24+、C11 编译器；测试还需要 Python 3.9+ 和 C++11 编译器。首次配置下载 lock 指定的 libuv 及启用模块的依赖，之后同一构建目录可复用依赖。

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --config Debug --parallel
ctest --test-dir build --build-config Debug --output-on-failure
cmake --install build --config Debug --prefix "$PWD/build/install"
```

默认共享库；静态构建增加 `-DBUILD_SHARED_LIBS=OFF`。测试/示例可分别通过 `SOLARIS_BUILD_TESTS`、`SOLARIS_BUILD_EXAMPLES` 关闭。Sanitizer 配置使用独立构建目录和 `-DSOLARIS_SANITIZER=address`（ASan/UBSan）或 `thread`，需要支持的 Clang/GCC 工具链。

原生共享库按平台命名为 macOS `libsolaris.dylib`、Linux `libsolaris.so` 或 Windows `solaris.dll`。Apple XCFramework 与移动平台打包不属于当前最小 SDK，按后续平台阶段交付。

安装后：

```cmake
find_package(Solaris CONFIG REQUIRED)
target_link_libraries(my_host PRIVATE Solaris::core)
```

包含 `<solaris/core.h>`，或按需包含 config/control/observe/probe/log/engine/error/version 头文件。静态安装（Windows 除外）是单个预链接对象，私有依赖已在其中且不导出；Windows 的静态安装另含私有依赖归档，需要一并保留。两种情况下链接都由导出目标完成。共享包包含其私有实现，不向宿主暴露 libuv 等私有依赖的 API。

### 发布包

推送 `v*` 标签后，`.github/workflows/release.yml` 以 Release 配置构建动态库与静态库：Linux x86_64/arm64、macOS arm64、Windows x86_64，以及交叉编译的 Android `arm64-v8a`/`armeabi-v7a`/`x86_64`（API 28，兼容 16 KiB 页；不提供 32 位 x86）和 iOS 真机/模拟器 arm64（iOS 15）。全部用 LLVM 编译：Linux 为 clang，Windows 为 clang-cl + Ninja + NASM（BoringSSL 保留 x86_64 汇编），Apple 与 Android 本就是 LLVM 工具链；常规 CI 用同样的编译器（共用 `.github/actions/llvm`），并另外交叉编译 `armeabi-v7a`，及早发现 32 位问题。安装后先由 `scripts/verify/package.py` 检查库，再用 `tests/consumer` 从安装目录构建一次，本机平台另外运行，交叉编译的只检查链接；最后连同 `SHA256SUMS` 发布到同名 GitHub Release。包名为 `solaris-core-<版本>-<平台>-<shared|static>`，Windows 为 `.zip`，其余为 `.tar.gz`；内容即上面的安装前缀：`include/solaris`、`lib`（Windows 动态库在 `bin`）、`lib/cmake/Solaris` 与 `share/Solaris`（许可证与示例）。手动运行可指定已有标签补发；不指定标签时只构建、检查并保留为工作流产物，不发布。AAR、XCFramework 等平台打包仍归宿主（见[平台边界](CONFIGURATION_AND_SDK.md#7-平台边界)）。

- **已剥离**：发布包用 `cmake --install --strip` 安装，库中不含调试信息（BoringSSL 在 Release 下也带 `-ggdb`），ELF 动态库也去掉了静态符号表。不另发未剥离的调试符号包；需要时用同一提交自行构建。
- **Android 的 C++ 运行时**：以 `ANDROID_STL=c++_static` 构建，动态库静态链接 libc++，不依赖 `libc++_shared.so`；版本脚本只导出公开 API，libc++ 符号不外露。
- **静态库是单个预链接对象**（Windows 除外）：安装时把 Solaris 与启用模块用到的私有依赖（libuv、BoringSSL、lwIP、nghttp2、llhttp、Brotli、BLAKE3）重定位链接（`ld -r`）为一个对象，`libsolaris.a` 只有这一个成员。其中只有公开 API（即动态库的导出表）保持全局：Apple 用 `-exported_symbols_list`，Linux/Android 用 `objcopy --keep-global-symbols`；其余符号都变为本地符号，所以宿主可以同时链接自己的 libuv、BoringSSL 等，也不会遇到同名成员。实现见 `cmake/SolarisPrelink.cmake`，只作用于安装，构建目录中的静态库不变。Apple 静态安装一次只含一种架构，多架构由宿主分别构建后用 lipo 或 XCFramework 合并。
- **静态消费者要链接的库**：预链接对象仍引用系统库和 C++ 运行时（BoringSSL 含 C++ 代码）。`find_package(Solaris)` 得到的 `Solaris::core` 已带上它们，纯 C 工程也无需启用 C++：Linux 为 libuv 用到的 `pthread`/`dl`/`rt`、`Threads::Threads` 与 `stdc++`，Apple 为 `Threads::Threads` 与 `c++`，Android 为 `dl`、`c++_static` 与 `c++abi`（以安装包的 `SolarisTargets.cmake` 为准）。不用 CMake 时按此手动链接。
- **Windows 静态包**保持原样：`solaris.lib` 加各私有依赖的 `.lib`，由导出目标一并链接；内部符号不隐藏，因为 COFF 工具链没有等价的重定位链接。Windows 的发布包不含调试信息（不生成 PDB），也不参与上面的库检查。

## 安装后的 C 配置宿主

安装包的 `share/Solaris/examples/config-host` 包含纯 C11 宿主、两份 loopback `.conf` 和独立 CMake 工程。
可将该目录复制到任意位置，用安装前缀构建；源码仅包含公开的 `<solaris/core.h>`：

```sh
cmake -S /path/to/config-host -B host-build -DCMAKE_PREFIX_PATH=/path/to/solaris-sdk
cmake --build host-build
./host-build/solaris_config_host /path/to/config-host/config_host.conf --ephemeral
```

宿主用一次 `solaris_engine_apply_config` 激活配置，`status` 从一个控制快照读取监听的实际端点与状态，并统计收到的运行时事件。
`--ephemeral` 将 `[Listener]` 中已声明的监听显式覆盖为临时端口，输出 configured/requested/actual；不会创建其他监听。
`--trust CA.pem` 把 CA 追加到系统信任库（裁掉 `tls_system_roots` 时它是唯一信任）。命令支持 `nodes`、`mode`、`select`、`probe`、`connections`、`traffic`、
`logs`、`close`、`load`、`stop` 和 `start`；失败 load 保留旧配置，EOF/quit 排空并销毁。
完整语法见 [样例说明](../../examples/config_host/README.md)。`installed_consumer` 会从搬迁后的包复制、独立构建并运行此样例。

## ABI 约定

正式发布前公开 ABI 不承诺兼容；以下规则适用于全部 12 个公开头文件。

- **命名。** `*_info_t` 是调用方持有、不含指针的普通结构体，由 `get_info` 等函数拷贝输出；`*_snapshot_t` 是 owned、不可变、带 retain/release 的句柄，通过 `get_info`（连接快照为 `count`）与按下标的 `get_<元素>(snapshot, index, &out)` 读取，越界返回 EINVAL，可在 engine 销毁后读取。配置 image、prepared 候选、诊断和 Fake-IP 检查点是按用途命名的 owned 对象。
- **异步操作。** prepare、commit、apply、set_mode、select、check_now、probe、关闭连接、Fake-IP 导出与内存回收都遵循同一形式：接纳时写入非零 operation ID；拒绝时写零，不持有任何输入，也没有回调或事件。每个操作恰好完成一次，可用 `solaris_engine_cancel` 请求取消。
- **回调形状。** typed callback 统一为 `(context, status, result, error)`，一律可省略（NULL）。它在控制 owner 上先于通用 OPERATION 事件执行。成功时 `result` 非 NULL、`error` 为 NULL；失败时 `error` 借用到回调返回，`result` 为 NULL，除非该操作说明了部分结果（probe 报告已观察到的节点/时延，关闭连接报告已请求关闭的数量）。省略回调时，owned 结果（prepared 候选、检查点）由 core 释放。
- **ABI 版本。** `SOLARIS_ABI_VERSION`（`<solaris/version.h>`）与 `solaris_abi_version()` 是精确匹配的守卫：公开结构体、枚举、常量、回调或函数签名的任何变化都必须递增它。`abi_version_contract` 对去掉注释与空白的公开头文件计算指纹，与 `modules/builtin.json` 记录的版本和指纹比对，不递增就失败。它不是兼容范围，也没有结构体大小或版本字段。当前为 1。正式发布前，公开接口的改动不递增版本号，只在 `modules/builtin.json` 中重新记录版本 1 的指纹；正式发布之后才按上述规则递增。
- **状态与文本。** `solaris_status_string`、`solaris_log_level_string`、`solaris_log_event_string` 返回进程级静态英文文本，未知码返回固定字符串；记录本身只含代码，宿主自行本地化。

## 已实现入口

| 函数 | 行为 |
| --- | --- |
| `solaris_engine_options_init` | 填充 worker、队列、资源和预算默认值 |
| `solaris_engine_create` | 同步创建，复制 options/host；失败输出 NULL |
| `solaris_engine_start` | 异步激活 I/O workers，进入新 generation |
| `solaris_engine_stop` | 关闭 I/O admission 并等待资源/回调排空；重复 stop 仍完成一次操作 |
| `solaris_engine_get_info` | 拷贝状态、控制操作计数、generation、worker 数与 I/O 预算统计 |
| `solaris_engine_cancel` | 请求取消尚未完成的非生命周期操作；已确定结果返回 ECLOSED，start/stop 不支持取消 |
| `solaris_engine_flush` | 等待入口时已接受操作及其回调完成 |
| `solaris_engine_destroy` | 关闭新操作，取消排队操作，等待回调/线程退出并释放 |
| `solaris_engine_trim_memory` | 异步按 MODERATE/CRITICAL 级别释放可回收内存，任何线程、任何状态可调用，见下文“内存压力” |
| `solaris_status_string` | 返回静态状态说明 |
| `solaris_version_string` | 返回产品版本字符串 |
| `solaris_build_module_count/get_module` | 列出本构建包含的内容，见下文“构建内容” |
| `solaris_abi_version` | 返回库的 ABI 版本，宿主与编译时的 `SOLARIS_ABI_VERSION` 比较 |
| `solaris_get_api` | 版本相同时返回包含全部公开函数的只读函数表，否则 NULL，见下文“运行时加载” |

公开 SDK 通过离线 Solaris Conf 编译、prepare、commit 激活 HTTP/SOCKS5/mixed 代理；下文说明资源和事务边界。
模式与节点选择、连接查询与关闭、流量、单次测速及日志通过下述公开接口访问。

**TUN。** `solaris_config_get_listener` 返回配置中的 `tun` 记录 ID；在每次 prepare 通过 `solaris_config_prepare_options_t.packet_sources` 传入同 ID 的附件，缺失时报 EINVAL。`SOLARIS_PACKET_SOURCE_FD` 需提前设为 nonblocking，指定 `SOLARIS_PACKET_FRAMING_IP` 或 `SOLARIS_PACKET_FRAMING_DARWIN`；core 在 prepare 接纳前复制且只关闭副本。更换设备且复用了 FD 数字或回调身份时，递增 `device_revision`。Apple `system` 栈另填 `interface_index`，其他平台保持 0。宿主需将 VPN 接口设为监听配置的 MTU（`mtu` 缺省 9000），核心不配置设备 MTU。`SOLARIS_PACKET_SOURCE_IO` 使用裸 IP，`emit` 在 I/O owner 调用，只借用包到返回；异步写须先复制。`retain`/`release` 可选成对提供，否则宿主自行保活回调上下文直到相关候选取消或设备排空。

commit 后从控制快照 `solaris_control_snapshot_get_listener` 读取该监听的 `source_generation`，调用 `solaris_engine_input_packets(engine, listener_id, generation, packets, count, &accepted)` 同步分派到 owner。每次提交同源的 1–32 个已到达报文，不为聚批等待；描述符和报文借用到返回。按顺序处理到第一个错误，`accepted` 是成功前缀的长度（不是发送保证）。队列满或同源回调重入返回 EBUSY，旧 generation 返回 EAGAIN；控制回调不能等待输入。规则更新复用相同的设备与栈；存量 TCP/UDP 保留捕获的路由计划。结构变化在 prepare 报告 `source_interrupted` 且不停止现有 source；commit 排空旧设备后才启动并发布替换。成功后用新的 generation 输入，旧包丢弃。失败时 error 说明中断及旧设备能否恢复，旧流不能恢复。stop 前先停宿主包生产者，stop/flush 完成后才释放附件上下文。宿主通过 `solaris_socket_policy_t` 保护出站 socket 并配置地址、MTU、路由和 DNS；core 不修改系统设置。
设备自行关闭（FD 读到 EOF 或出错）时，core 发出 `SOLARIS_EVENT_LISTENER`，该监听在控制快照中变为 FAILED，见下文“运行时事件与监听状态”。

Apple NetworkExtension 可在 `setTunnelNetworkSettings` 完成后用 `<solaris/platform.h>` 的 `solaris_platform_find_utun` 查找进程已有的 utun fd、接口名和索引，返回 fd 未复制；之后不得读取 `packetFlow`。非 Apple 平台返回 ENOTSUP。
内部 Direct 与系统 resolver 的边界见 [M1 实现说明](M1_DATA_PATH.md)。

## 离线 Solaris Conf 编译

`solaris_config_compile_bytes` 编译有界内存中的 Solaris Conf，`solaris_config_compile_file` 读取一份有界文件再编译。
这两个入口是同步操作，应在宿主工作线程调用；不解析域名、建立 TLS、拨号或绑定监听端口。
成功只表示产生不可变配置 image。编译失败时 config 为 NULL，诊断对象仍可能存在，必须释放。

```c
#include <solaris/core.h>
#include <stdio.h>

int inspect_config(const char *path) {
    solaris_config_options_t options;
    solaris_config_options_init(&options);
    solaris_config_t *config = NULL;
    solaris_diagnostics_t *diagnostics = NULL;
    solaris_error_t error;
    solaris_status_t status = solaris_config_compile_file(
        path, &options, &config, &diagnostics, &error);
    for (size_t i = 0; i < solaris_diagnostics_count(diagnostics); ++i) {
        solaris_config_diagnostic_t item;
        if (solaris_diagnostics_get(diagnostics, i, &item) == SOLARIS_OK)
            fprintf(stderr, "%s:%u:%u %s: %s\n", item.source,
                item.line, item.column, item.path, item.message);
    }
    solaris_diagnostics_release(diagnostics);
    if (status != SOLARIS_OK) return 1;
    solaris_config_info_t info;
    status = solaris_config_get_info(config, &info);
    solaris_config_release(config);
    return status == SOLARIS_OK ? 0 : 1;
}
```

输入 bytes、options 字符串、`resources` 数组及其字节块、parser 生命周期均不被 image 借用。config/diagnostics 的 retain/release 可跨线程使用；
`get_info`、`get_node`、`get_listener`、`diagnostics_get` 返回调用者持有的纯值拷贝，公开节点信息不含密码。
节点信息的 `underlying_id` 是 `underlying-proxy` 指向的节点或组 ID，零表示直接拨号（代理链见[原生配置](CONFIGURATION_AND_SDK.md#14-proxy)）。
`fingerprint` 是不包含凭据的非加密结构摘要，不能用于判断完整配置相等、跳过认证更新或安全校验。
`source_name` 用于诊断，`base_directory` 仅作为来源元数据保留；file 入口默认使用 Solaris Conf 所在目录。
`RULE-SET` 使用的内容必须由宿主经 `solaris_config_options_t.resources` / `resource_count` 显式传入内存字节块（受 `resource_limit_bytes` 约束，缺省 4 MiB、上限 64 MiB）；内核不读取本地规则集文件或网络，更新规则集通过提供新资源重新编译并走 `prepare → commit` 完成。
编译不读取证书或客户端密钥。TLS 的宿主 trust 在 prepare 中注入，不能把 mihomo 的客户端 `certificate/private-key` 当作 CA。

输入字节、总分配预算、单 token、行长、节点、声明条目和诊断条数分别有上限，使用 options 初始化函数取得默认值。
未知版本/段/键、重复项、无效引用、未编入模块均明确报错；不再提供 YAML 的 depth_limit/alias_limit。支持范围见[能力矩阵](COMPATIBILITY.md)。

## 代理配置的准备与提交

| 函数 | 行为 |
| --- | --- |
| `solaris_engine_apply_config` | 一次操作完成 prepare 与 commit（`SOLARIS_OPERATION_CONFIG_APPLY`），回调给出提交的 revision 或错误；可取消 |
| `solaris_engine_prepare_config` | 接纳后持有 image、复制 PEM 和监听覆盖参数，在所有 worker 创建模块及候选监听；成功回调交出 owned prepared handle |
| `solaris_engine_commit_config` | 以 prepared 的 base revision 做 CAS，原子发布全部入口与选路配置；回调结果给出提交的 revision |
| `solaris_prepared_config_get_info/get_listener` | 拷贝候选状态、运行 generation、base/committed revision 与真实监听地址 |
| `solaris_prepared_config_retain/release` | 跨线程管理候选元数据；释放最后一个未提交引用会异步放弃候选资源 |
| `solaris_config_get_listener` | 获取离线监听 ID、名称、类型名与编译地址；尚未分配 worker，`worker_id=UINT32_MAX` |
| `solaris_control_snapshot_get_listener` | 当前 active 配置的实际监听及其状态，与节点、策略组同属一个快照 |

三个监听读取入口对应三个不同对象：离线 image（取得 ID 以填写覆盖和包源）、prepared 候选（提交前检查实际端口与 `source_interrupted`）、控制快照（当前生效的监听与运行状态）。三者使用同一个 `solaris_config_listener_info_t`；只有控制快照中的记录是 ACTIVE 或 FAILED，其余为 INACTIVE。

接入顺序：

1. 在宿主工作线程离线 compile，并处理诊断。
2. start engine，等待 start 的结果；仅有 RUNNING 不能说明代理就绪，首次提交前控制快照返回 ECLOSED。
3. 初始化 `solaris_config_prepare_options_t`，调用 apply。API 接纳后可立即释放调用方的 image、网络快照、PEM 和覆盖参数。回调给出的 revision 才表示新配置生效；失败或提交前取消保持原 active 配置。
4. 需要在提交前检查候选时改用两步：prepare 成功回调取得一个 owned handle，检查实际绑定地址与 `source_interrupted`，再调用 commit。commit 接纳会额外持有 handle，调用方可立即 release。

apply 与分开的 prepare + commit 语义相同：同样的输入、EBUSY/EAGAIN/取消规则与失败回收；它只是一个 operation ID、一次回调和一个 OPERATION 事件。apply 在 prepare 完成后立即以同一操作提交，期间有其他提交改变 base revision 时以 EAGAIN 失败。

prepare 必须在已启动的 runtime 上执行。它可提前绑定并 listen，但候选端口不接纳代理协议业务；外部 TCP 握手可能成功后被关闭。
每个物理监听由固定 worker 接纳；多个监听可分布到多个 worker。每个 worker 都有完整模块实例，单端口尚无跨 worker 接纳分发。
`udp-relay=false` 同时过滤选路能力并拒绝实际 datagram open。

**TLS 信任。** 普通 TLS 节点、HTTPS 健康检查与单次测速、加密 DNS 上游使用同一套规则：

- 构建含可裁剪模块 `tls_system_roots`（`SOLARIS_ENABLE_TLS_SYSTEM_ROOTS`，默认开启）时，默认信任操作系统的根证书库；
  `trust_pem/trust_length` 中的 CA PEM **追加**到系统库之上，不替换系统库，因此 PEM 可以为空。
- `trust_flags` 设为 `SOLARIS_TRUST_PEM_ONLY` 时只信任该 PEM，此时 PEM 必须存在。裁掉该模块后始终只信任 PEM，缺失时 prepare 返回 EINVAL。
- PEM 上限为 `SOLARIS_TRUST_PEM_MAX_BYTES`（4 MiB，prepare 与 probe 共用），接纳前复制并计入 engine 缓冲预算；
  `trust_flags` 的未知位返回 EINVAL。PEM 无效或证书身份不匹配均失败；系统库一个根证书也没有且未提供 PEM 时返回 ENOTSUP。
- 没有关闭验证的开关（`.conf` 不接受 `skip-cert-verify`），信任来源不改变 ClientHello。

每次 prepare 创建一个共享的不可变 trust 对象（加密 DNS 另建一个），新候选的加密连接不会复用以旧 trust 校验过的连接。各平台的系统库如下：

| 平台 | 系统库 | 校验方式 |
| --- | --- | --- |
| macOS / iOS | Security.framework 的信任设置，含用户和 MDM 安装的根证书 | 宿主 PEM 先在 owner 上用 BoringSSL 同步校验，命中即通过；否则在 owner 事件循环的 libuv 线程池调用 `SecTrustEvaluateWithError`（SSL 策略 + DNS 名或 IP），结果投递回 owner 后继续握手。该调用可能联网获取中间证书或吊销信息 |
| Android | `/apex/com.android.conscrypt/cacerts`（Android 14+），否则 `/system/etc/security/cacerts` | 进程内首次创建 trust 对象时读取一次（prepare/probe 的后台工作线程，不在 owner 上），加入每个 trust 对象的 BoringSSL 证书库 |
| Linux 等 POSIX | `SSL_CERT_FILE`，否则第一个存在的发行版捆绑文件（`/etc/ssl/certs/ca-certificates.crt`、`/etc/pki/tls/certs/ca-bundle.crt` 等）；`SSL_CERT_DIR`（冒号分隔），否则仅在未找到捆绑文件时读取 `/etc/ssl/certs`、`/etc/pki/tls/certs` | 同 Android，读取一次 |
| Windows | CryptoAPI 当前用户的 `ROOT` 视图（含本机、组策略与企业根），只取可用于服务器认证的证书 | 同 Android，枚举一次。Windows 有些根证书要等系统链引擎首次用到才下载，此前不在列表中，可由宿主 PEM 补充 |

除 Apple 每次握手都询问系统外，系统库在进程内只读取一次，之后安装的根证书需重启进程生效。Android 用户安装的 CA 不在系统目录中，不被信任，与 Android 7 以来应用的默认网络安全配置一致。
Solaris Conf 外部证书资源、客户端证书以及额外 TLS 组合仍按兼容矩阵逐项接入。

**Fake-IP 停止与检查点。** 首次启用及同一 engine stop/start 后首次启用，都须设置 `SOLARIS_FAKEIP_HOST_DIRTY_RECORDED`，表示宿主已在运行前持久化 dirty 标记。首次启用另须二选一：

- `SOLARIS_FAKEIP_HOST_FRESH_POOL`：宿主确认该数值范围没有客户端仍可能使用的旧预约。不确定就不能声明 fresh。
- `solaris_config_prepare_options_t.fakeip_checkpoint`：提供版本化检查点字节及宿主独立保存的最新 clean manifest（`pool_epoch`、`seal_id`、`latest_seal_id`、`clean`）。字节在接纳前复制，仅新 engine 尚未发布的 pool 可导入。prepare 私下校验与构建，commit 成功才发布；失败、过期候选与放弃均不会替换或固定 pool。相同 engine stop/start 保留内存里的预约、可见期、隔离期与分配位置，不导入文件。

宿主先停止设备生产、执行 engine stop 并等待排空，然后用 `solaris_engine_export_fakeip_checkpoint` 排队导出。成功 typed callback 转移 owned checkpoint 引用，先于 `SOLARIS_OPERATION_FAKEIP_EXPORT`；`solaris_fakeip_checkpoint_bytes` 借出字节与元数据，`solaris_fakeip_checkpoint_release` 释放。导出和 start 按操作顺序串行；已导入或导出的 seal ID 只能递增。输出包含剩余持续时间和完整性校验，不含 wall clock 或文件路径。

**内置检查点文件。** `solaris_engine_options_t.fakeip_checkpoint_path` 为 NULL（缺省）时库不读写任何文件，按本节其余部分由宿主持久化。设置为 UTF-8 文件路径（1–4095 字节，create 时复制；父目录须已存在，engine 另写同目录的 `路径.tmp`）后，engine 自己保存地址池：

- **导入。** 某次 prepare 创建本 engine 的地址池、且宿主既没有提供 `fakeip_checkpoint` 也没有声明 `SOLARIS_FAKEIP_HOST_FRESH_POOL` 时，在后台线程读取该文件并导入（宿主的显式输入优先）。此模式下不需要 `SOLARIS_FAKEIP_HOST_DIRTY_RECORDED`，文件本身就是 engine 的持久记录。文件缺失、不可读、超过 `SOLARIS_FAKEIP_CHECKPOINT_MAX_BYTES`、损坏或属于另一地址池（范围或 epoch 不同）时，地址池从空开始并写一条 `SOLARIS_LOG_FAKEIP_CHECKPOINT` 日志（component `fakeip`），prepare 绝不因此失败。日志 status：OK（已导入，INFO）、ECLOSED（没有文件，INFO）、EIO/EOVERFLOW（不可读/过大，WARNING）、EINVAL（损坏，WARNING）、EACCESS（不匹配，WARNING）。
- **写入。** 新映射出现后约 2 秒（防抖，期间的新映射合并为一次写入）以及 engine stop 或 destroy 时，worker 0 取一份快照，由控制线程的 libuv 异步文件请求写入：写 `路径.tmp`、fsync、close，再 rename 覆盖原文件，阻塞 I/O 在 libuv 线程池执行，不占用任何 owner 循环。stop 等这次最终写入完成后才完成，因此 stop 的 OPERATION 事件之后文件已是最新。写入失败只记 WARNING（status EIO）日志，不影响运行。同一 engine 的 stop/start 仍以内存中的地址池为准，不重新读文件。
- **语义。** 这是尽力而为的持久化：正常 stop/destroy 保存全部映射；进程崩溃或被系统杀死时，最后一次写入之后约 2 秒内新建的映射会丢失，重启后这些数值地址可能被重新分配。文件格式与导出检查点相同，但它不是 clean manifest，不能代替宿主独立保存的 manifest 传给 `fakeip_checkpoint`。导出接口照常可用，与文件互不影响。需要严格的 dirty/clean 证明时不设置该路径，按下文由宿主持久化。

未设置该路径时库不读写检查点文件。宿主须先把字节及新 manifest 写入持久存储，再原子发布 latest clean 指针；写入失败或进程非正常退出时不得用旧合法文件冒充最新 clean。冷启动导入前先取得独立可信的 latest clean manifest，再持久化本次运行的 dirty 标记；两者不同。导入比对 epoch/seal/latest 与范围，重新按本地单调时间保守计时；校验和只检测损坏，不能验证真实性，也不能单靠 wall clock 或修改 epoch 证明新鲜性。无法证明 clean 且不能确认不重叠范围时拒绝启用。

状态：`EINVAL` 拒绝损坏、错误版本、重复记录和不完整输入；`EOVERFLOW` 拒绝超过 `SOLARIS_FAKEIP_CHECKPOINT_MAX_BYTES` 的输入；`EACCESS` 拒绝缺失声明、dirty/过期或不匹配的 manifest/范围、非递增 seal；`EBUSY` 表示已有 pool 的重复导入或运行时导出，`ECLOSED` 表示没有已发布的 pool 可导出。预算不足返回 `ENOMEM`。

`solaris_config_prepare_options_t.network` 可提供新的不可变网络快照。未提供时继承当前活动配置的快照；没有活动配置时使用 `solaris_host_t.network`。
快照随配置事务生效，换网（如 Wi-Fi 切到蜂窝）不需要 stop/start。prepare 不影响运行中的 DNS 服务；commit 发布不同 `network_revision` 的快照时，
DNS 服务改用新快照的系统 DNS 服务器与 hosts、地址族和 socket 策略，清空缓存并关闭旧网络的上游连接（UDP、TCP、DoT、DoH）。
在途查询以及旧配置此后发起的查询返回 ENETWORK_CHANGED，旧网络的答复不写入缓存。`network_revision` 不变时保留缓存与连接；
修订号只比较是否相同，回到先前的网络也按切换处理。提交失败时 DNS 服务与原配置不变。

物理 TCP 出站和已接纳的入站默认启用 `TCP_NODELAY`。出站每次拨号在宿主 socket policy 前设默认值；宿主可通过借用的 dup fd 关闭，core 在 connect 时不会再覆盖。

宿主可用 `bindings` 按已存在的 listener ID 覆盖数字地址和端口。地址 NULL 保留编译地址，端口 0 明确请求临时端口；
原生配置的端口 0 被拒绝；禁用监听应移除对应 `[Listener]` 条目。编译、候选与 active 快照的 `solaris_config_listener_info_t.type` 都是模块类型名字符串；宿主仍按 ID/名称识别监听。快照同时提供 configured、requested 和实际地址/端口，以及 `binding_overridden`。
同地址、端口和传输组合的物理监听可以复用，逻辑入口交换端口和认证变更在 commit 一次切换；重叠端点的传输组合变更或通配地址与具体地址的重叠变更返回 ENOTSUP，需 stop/start。

同一 engine 同时只执行一项 prepare；另一项开始执行时若已有 prepare，会以 EBUSY 完成。可以依次准备并持有多个候选。
base revision 在 prepare 开始执行时固定，后台工作期间发生的提交不会改变它；先成功提交的候选推进 revision，其余旧 base 候选 commit 返回 EAGAIN 并撤销。
commit 开始前取消不会消耗 handle；开始后候选为一次性。取消与发布共享线性化边界，发布后不能被报告为未应用的取消。
typed callback 遵循上文的统一形状，均可省略；没有回调的 prepare 成功后由 core 释放候选，结果只能从事件状态得知。
失败回调等待候选资源排空，避免失败后端口仍被本次候选占用。

旧 TCP 在接纳时固定配置，包括尚未完成握手的连接。旧 UDP association 固定 plan，可以继续创建新的目标映射或地址族通道；
提交后先释放旧物理监听引用，再等待存量连接和 plan 排空后退休模块。现存 SOCKS5 UDP 控制连接在新建 association 时按逻辑入口 ID 查询新配置；
入口删除、禁用 UDP 或认证策略变化会拒绝新关联，已存在的关联保持原配置。UDP association 空闲回收与控制 TCP 生命周期分开。

stop 清空 active、关闭全部业务资源并使未提交候选失效；重启需要重新 prepare/commit。候选 handle 只保留可读元数据，
不会阻止 stop/destroy，销毁 engine 后仍可读取并释放已持有的 handle。revision 在 stop 后继续递增；没有 active 配置时控制快照返回 ECLOSED。
成功提交的 handle 保持历史 COMMITTED 状态与 applied revision，不代表该配置仍 active；当前状态以 engine 快照为准。
从 prepare 回调提交 commit 时，之前已进入的 flush 不会自动等待这个后续操作；等待对应 commit 事件，或在提交后再建立屏障。

## 运行时事件与监听状态

`on_event` 除了报告宿主提交的操作完成（`SOLARIS_EVENT_OPERATION`），还报告 core 自己发生的变化。事件结构体以 `kind` 区分：

| kind | 含义与字段 |
| --- | --- |
| `SOLARIS_EVENT_OPERATION` | 操作完成：`operation_id`、`operation`、`status`、`config_revision` |
| `SOLARIS_EVENT_LISTENER` | active 配置的监听 socket 或包源自行关闭（socket 错误、设备 EOF/错误）：`listener_id`、`status`（失败原因）、`config_revision` |
| `SOLARIS_EVENT_SELECTION` | 策略组选择，均带 `config_revision` 与 `selection_revision`。每次 commit/apply 成功后，每个有选择的组（load-balance 除外）各一次：`selection_reason` 为 `SOLARIS_SELECTION_CONFIG`，`group_id`、`selected_id` 为该组及其当前成员。之后健康检查改变选择或 FLOW 组可用成员时：`selection_reason` 为 `SOLARIS_SELECTION_HEALTH`，`group_id`（多个组同时变化时为 0）与该组的 `selected_id`（load-balance 或多个组时为 0） |

运行时事件同样只在控制 owner 上调用宿主，从不在 I/O worker 上调用。生产者只登记状态：每个监听最多欠一次通知，选择变化合并为一个摘要，一个控制节点按当前 active 配置统一投递，因此反复失败的设备不会造成排队或刷屏。属于已被替换配置的事件随之丢弃。
宿主因此可以只靠事件得知每份配置的初始选择：commit/apply 后的一组 CONFIG 事件报告投递时的最新状态，与它同时欠下的健康变化并入其中，不再单独报告；它与该提交的 OPERATION 事件之间没有先后保证。宿主发起的 stop 与 set_mode/select 不产生运行时事件，由自己的 OPERATION 事件报告。运行时事件不是操作，flush 不等待它们；结束该配置的 stop 的事件之后不会再投递。

同样的状态可以轮询：控制快照中每个监听的 `state` 为 ACTIVE 或 FAILED，`last_error` 是首次失败的状态。FAILED 保持到某次提交替换该监听（例如提供新的设备与 `device_revision`）。已失败的包源不能被原样复用：以同一设备重新 prepare 返回 EAGAIN。

## 模式与节点选择

`solaris_engine_get_control_snapshot` 返回当前 active 配置的 owned 不可变副本，没有 active 配置时返回 ECLOSED。通过 `get_info/get_listener/get_node/get_group/get_group_member` 读取同一捕获点的 revision、监听、配置、选择和健康状态，再用 `solaris_control_snapshot_release` 释放。
`solaris_group_info_t` 包含组类型 `kind`、直接成员的选中 ID 与上次 ID，以及 `selection_reason`（CONFIG、MANUAL、HEALTH）与 `reason_revision`。
`load-balance` 的两个选中 ID 为零，改报 `strategy` 和各成员的 `alive` 标记（UNKNOWN/PASS 可用）；其他组的 `strategy` 为空。成员 ID 可为节点或子组。
`solaris_group_member_info_t` 另报告健康状态、成功时延（`latency_ns`）和 `check_revision`；没有有效检查时 revision 为零，手动组没有自己的探测结果。时延/健康更新若未改变选中成员或 alive 集合，不推进选择 revision。
这些元数据没有凭据，不保活运行时资源，engine 销毁后仍可读；需要跨持有者共享时使用 retain。

`solaris_engine_set_mode` 和 `solaris_engine_select` 均是异步操作，必须提供快照中的非零 `config_revision`。
执行时配置已变化则返回 EAGAIN；错误的组/成员或模式返回 EINVAL。只有 MANUAL 组允许手动切换，其他组通过完成回调返回 ENOTSUP。
成功结果提供 config/selection revision；模式或选择没有变化时保持 selection revision。手动选择不被健康探测覆盖。
模式/选择变化不推进 config revision，因此不会使只因控制变更而准备的候选失效。没有 GLOBAL 的裁剪构建不能切到 global。
GLOBAL 的成员依次为全部组、全部节点、DIRECT 与 REJECT，初始选择第一个成员；global 模式按配置的 `global-bypass-private`（缺省开启）让私有与特殊目的地直接走 DIRECT，Fake-IP 地址按恢复后的域名判断（见配置规范 1.3、1.5）。
无 Rule 的 direct/global 配置不能切到 rule；提交候选时如需要保留的当前模式为 rule，候选也必须有显式 FINAL，否则返回 EINVAL 并保留旧配置。

TCP 在接纳时固定控制视图，包含仍在协议握手或 DNS 阶段的连接；UDP 在首条有效包登记 association 时固定。
接纳沿子组选择至实际叶节点。后续切换只影响新的接纳；旧连接保持原 plan。reload 在提交点保留当前模式和仍有效的手动组成员；
不会覆盖准备期间的最新手动选择。失效成员回到组配置缺省；健康结果按网络修订与探测键决定是否保留。

## 连接与流量

`solaris_engine_get_connections` 返回 owned 连接快照，可选择包含有界关闭历史；快照用 retain/release 管理，
`solaris_connection_snapshot_count/get_connection` 读取纯值。单条查询使用 `solaris_engine_get_connection` 和完整 `{generation,id}`，不得仅按 id 跨代操作。
记录覆盖 TCP 接纳、握手和等待路由的阶段，以及 UDP association；尚未选路时 node/目标可能尚未确定。
SOCKS5 UDP 控制 TCP 保留自身零业务字节记录，UDP association 单独计数，以便关闭全部也能撤销空闲控制连接。

记录包含配置/选择 revision、实际叶节点、规则索引、flow owner 的 `worker_id`、目标、状态、字节包数及待处理队列。
叶节点是链式节点时，`hop_ids[0..hop_count)` 按拨号顺序列出该流经过的下层节点（第一跳在前，也是唯一使用宿主 socket 策略的物理连接），下层组已解析为取得 plan 时选中的节点；最多 `SOLARIS_CONNECTION_HOP_LIMIT`（7）个，`hop_count` 为零表示不经代理链。TUN 监听快照的 `worker_id` 是 stack owner，可能与连接记录不同。
`original_target` 是接纳时的客户端目标；`logical_target` 是规则采用的目标；`sniffed_target` 只记录采用的嗅探名称；`dial_target` 是交给出站的目标，不保证已做出站 DNS 解析。`domain_source` 区分无域名、显式名称、Fake-IP 恢复和嗅探；数字目标不因嗅探或 Fake-IP 而被覆盖。
`rule_index=UINT64_MAX` 表示模式选择或默认 DIRECT，没有匹配规则；未完成路由的字段不能解释为已选路证据。
公开信息不包含认证密码或用户名。

`solaris_engine_close_connection` 与 `solaris_engine_close_connections` 是异步操作。
后者在线性化点捕获当前已接纳连接，不关闭 admission，后来建立的连接仍可用。
完成回调的结果给出捕获数量（取消时也有），并等待这些连接、待定路由与通道排空。
开始关闭后取消不会重新打开连接，取消结果同样等待清理完成，并保留已捕获的 matched 数量。
单条关闭的 generation 不匹配返回 EAGAIN；不存在或已关闭的 ID 返回 ECLOSED。要停止整个 engine，使用 stop。

`solaris_engine_get_traffic` 返回 USER/PROBE 两个逻辑计数桶和 engine 物理 socket 汇总。
逻辑字节在代理协议转换之前、同一应用数据只计一次；物理计数位于 TLS/协议/共享 session 下方，
只包含出站 socket payload，不含 IP/TCP/UDP 包头。共享 AnyTLS session 等场景无法准确按 USER/PROBE 拆分物理字节，
因此物理计数只提供总体，不能把它与逻辑字节相加。
这些是运行中的多 worker 观测汇总，并非所有 owner 同时刻的全局屏障。

## 健康检查、单次测速与日志

`solaris_engine_check_now` 提交非零配置 revision 和节点/组 ID，立即刷新匹配的已配置检查：节点按其已配置的 URL；组的每个直接成员一条路径，成员节点本身，成员组取它当前路由到的叶节点（路径经过 load-balance 时没有单一叶节点，刷新其下全部叶节点）；自动组按自己的 URL，手动组复用这些叶节点已存在的检查。自动组中成员组的健康结果就是其当前叶节点的结果，计数也按这些路径。
已在途的相同检查由多个调用共享；取消只移除当前调用的等待，不取消共享检查。完成回调报告成功/失败探测数量，探测 FAIL 本身不算操作失败；无配置检查时异步返回 ENOTSUP。检查结果若改变了自动组的选择，宿主另收到 `SOLARIS_EVENT_SELECTION`。
提交不同 `network_revision` 的宿主网络快照时，健康结果置为 UNKNOWN 并立即重探测，旧检查等待返回 ENETWORK_CHANGED。
`network_revision` 不变则保留仍存在的探测键及其时延，旧配置的检查等待返回 EAGAIN；stop 取消等待和检查。裁掉健康服务后 `check_now` 返回 ENOTSUP。

需要对任意节点/组和任意 URL 做独立测量时，初始化 `solaris_probe_options_t` 并调用 `solaris_engine_probe`；单次测速不写入策略组健康状态。
目标可以是任意节点或策略组（包括 GLOBAL 与嵌套组）：组按它当前路由到的路径测量，逐层沿选择解析到叶节点（结果的 `node_id`），并经过该节点完整的 `underlying-proxy` 链；load-balance 以测速 URL 的目的选择成员。宿主要测一个组的全部成员时，对每个成员各发一次测速：成员组得到的就是其当前叶节点的结果。
config_revision 为 0 时在操作开始捕获当前配置；非零时检查该 revision，过期返回 EAGAIN。
URL 最多 2048 字节、PEM 最多 `SOLARIS_TRUST_PEM_MAX_BYTES`（4 MiB），接纳前复制，宿主可在调用返回后释放输入。
HTTPS 按上文的 TLS 信任规则（系统库加 PEM，或 `trust_flags` 为 `SOLARIS_TRUST_PEM_ONLY` 时只用 PEM）验证证书链及目标身份；
只用 PEM 却未提供 PEM 时提交即返回 EINVAL，TLS 被裁剪时 HTTPS 返回 ENOTSUP。

测速只发送一次 HEAD，完整 2xx/3xx 响应头与请求写入完成才成功；不跟随重定向、不重试、不测正文吞吐。
默认超时 5000 ms。用通用 `solaris_engine_cancel` 取消；typed 回调在资源排空后交付一次，状态在回调参数中，结果含实际配置/选择 revision、
节点、逻辑连接 ID、HTTP 状态、时延与字节数，失败时也报告已观察到的部分。时延记录结果决定时刻，资源清理或 OS 取消延迟不计入时延。
probe 的 OPERATION 事件 config_revision 为 0，因为它没有发布配置；读取 typed 结果获取观察到的配置。
stop/destroy 等待已接纳的 probe 完成取消和回调。

`solaris_engine_get_logs(engine, after_sequence, max_records, ...)` 从固定容量环取得 owned 快照。
记录按 sequence 递增；下一次使用返回的 cursor，max_records 为 0 取环容量。
`overwritten/dropped` 是累计覆盖/丢弃数，`missed` 表示当前 cursor 已落后于保留窗口。
日志只公开安全 component、事件类别、status 和标识元数据，不复制 peer 原始文本、URL 或凭据。
该接口为轮询拷贝，不在 I/O worker 调用宿主回调；快照可在 engine 销毁后读取和释放。
`solaris_log_level_string` 与 `solaris_log_event_string` 把记录中的级别和事件码映射为静态英文文本，记录仍只保存代码。
`SOLARIS_LOG_FAKEIP_CHECKPOINT`（component `fakeip`）只在设置了 `fakeip_checkpoint_path` 时出现，报告检查点文件的导入结果与写入失败，见上文“内置检查点文件”。

## 构建内容

`solaris_build_module_count` 与 `solaris_build_get_module(index, &info)` 列出本构建实际包含的内容，按 `kind` 分组，进程内不变：

| kind | 名称 |
| --- | --- |
| `SOLARIS_MODULE_FEATURE` | 启用的可裁剪模块，即 `modules/builtin.json` 中带 `SOLARIS_ENABLE_*` 选项的模块名，如 `tls`、`reality`、`probe`、`tun_lwip` |
| `SOLARIS_MODULE_OUTBOUND` | `[Proxy]` 类型词，如 `ss`、`vless`、`direct` |
| `SOLARIS_MODULE_LISTENER` | `[Listener]` 类型词，如 `mixed`、`tun` |
| `SOLARIS_MODULE_NETWORK` | 代理网络 `network=` 取值，如 `ws`、`grpc` |
| `SOLARIS_MODULE_GROUP` | `[Proxy Group]` 类型词 |
| `SOLARIS_MODULE_RULE` | `[Rule]` 类型词，如 `DOMAIN-SUFFIX` |
| `SOLARIS_MODULE_DNS_TRANSPORT` | DNS 上游 scheme：`udp`、`tcp`、`tls`、`https` |
| `SOLARIS_MODULE_PLUGIN` | 流插件，如 `shadow-tls` |

名称来自构建时生成的静态注册表，与配置编译器使用的是同一份；宿主可据此隐藏不可用的协议，或在配置因模块未编入而返回 ENOTSUP 前给出提示。

## 运行时加载（dlopen）

宿主可以不链接 SDK，而在运行时加载下载的新版内核。`<solaris/api.h>` 的 `solaris_api_t` 是全部公开函数的函数表，成员名为导出名去掉 `solaris_` 前缀、签名相同；它由 `modules/builtin.json` 的导出清单生成，除 `solaris_get_api` 外每个导出都在表中且仅此而已，`dlopen_sdk_contract` 用 dlopen/dlsym 逐项核对。

```c
void *library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
solaris_get_api_fn get_api = NULL;
void *symbol = library ? dlsym(library, "solaris_get_api") : NULL;
memcpy(&get_api, &symbol, sizeof(get_api));
const solaris_api_t *api = get_api ? get_api(SOLARIS_ABI_VERSION) : NULL;
if (!api) { /* 不使用这个库，继续使用当前内核 */ }
```

- **先检查 ABI 版本。** 只需解析 `solaris_get_api` 一个符号，并传入宿主编译时的 `SOLARIS_ABI_VERSION`；返回 NULL 表示版本不同，宿主不得使用该库。`solaris_abi_version()` 仅用于诊断。没有兼容范围：任何不同都拒绝。
- **只在服务重新启动时换版本。** 在下一次 VPN 服务启动时加载新库，不在运行中的进程里替换，一个进程只使用一个版本；不要 dlclose：库内线程、回调入口和静态状态在卸载后失效。
- **用新内核重新编译配置。** 配置 image、prepared 候选与各类快照属于加载它们的库，不能交给另一个版本；换版本后用新内核重新编译 `.conf` 再 apply。
- **Fake-IP 状态经检查点跨版本。** 旧内核 stop 后用 `solaris_engine_export_fakeip_checkpoint` 导出并持久化，新内核首次 prepare 时导入；检查点格式不被新版本接受时导入失败，宿主按没有 clean 检查点处理，不能因此声明 fresh。
- **来源与回滚由宿主负责。** 签名校验、下载完整性、失败回滚与防降级都在宿主侧完成，内核不验证自身来源。
- **分发限制。** iOS（App Store）与 Google Play 分发的应用不允许下载并执行新的可执行代码；这些平台只能随应用更新内核。

## Worker 与预算

| options 字段 | 默认值与范围 |
| --- | --- |
| `io_workers` | 默认 1，支持 1–32；另有一个控制线程 |
| `command_capacity` | 控制队列默认 32，范围 1–1024 |
| `io_queue_capacity` | 每 worker 普通队列默认 128，上限 65536 |
| `io_resource_limit` | 每 worker scope 默认上限 1024，可设到 65536；包括内部 deadline/request scopes |
| `buffer_limit_bytes` | engine 共享 I/O 分配预算，默认 16 MiB；包含缓冲、通道与请求元数据，不等于 RSS |
| `fakeip_checkpoint_path` | 默认 NULL（Fake-IP 持久化由宿主负责）；设置后由 engine 读写该文件，见上文“内置检查点文件” |

以上零值取默认。创建时 worker 停放，start 激活，stop 排空并停放，destroy 才释放线程。worker 数在 engine 生命周期内固定。

## 内存压力

平台的内存压力通知目前只能记日志；`solaris_engine_trim_memory(engine, level, callback, context, &operation_id, &error)` 让 engine 真正释放内存。
它是普通异步操作（`SOLARIS_OPERATION_TRIM_MEMORY`）：任何线程调用都只排队、不阻塞，可以直接在系统回调里调用；未知级别返回 EINVAL，队列满返回 EBUSY；重复请求不合并，各自完成一次。
任何状态都接受：未启动或已停止的 engine 只回收 engine 级缓存。控制线程先回收 engine 级缓存，再把一次回收任务投递到当前配置的每个 I/O worker，
在该 worker 的其他工作之间执行，因此只触碰各自 owner 的状态，与在途流量互不打断。全部 worker 完成后 typed callback 在控制线程收到
`solaris_memory_trim_result_t`：`cache_entries` 是丢弃的缓存记录数（DNS 答复、TLS 会话条目、Fake-IP 映射），`idle_connections` 是被要求关闭的空闲池化连接数；这些连接的内存在各自关闭完成后归还，可能晚于回调。

| 级别 | 释放的内容 | 代价 |
| --- | --- | --- |
| `SOLARIS_MEMORY_MODERATE` | 超过 serve-stale 窗口、已无法再返回的 DNS 答复（新鲜答复与仍可按 stale 返回的答复保留）；已过期的 TLS 会话票据；TTL 与复用隔离期都已结束、没有租约的 Fake-IP 映射 | 无：只丢弃已经不可用的数据 |
| `SOLARIS_MEMORY_CRITICAL` | MODERATE 的全部，加上全部 DNS 答复与 TLS 会话票据；所有空闲的池化上游连接：没有子流的 AnyTLS/Naive 多路复用会话（包括 `min_idle_sessions` 保温的会话）、没有请求的 XHTTP/gRPC HTTP/2 连接、没有在途查询的 DNS 上游连接 | 之后的查询与连接需重新解析、握手，产生一次延迟 |

两个级别都不关闭承载流量的连接或 UDP association，不中断在途 DNS 查询，也不回收客户端仍可能使用的 Fake-IP 映射（仍可见、有租约或在隔离期内）。
空闲的流本身不按级别关闭：核心没有流级活动时间，宿主需要时可用 `solaris_engine_close_connections` 显式关闭。

平台映射由宿主的薄层完成（Solaris 只提供 C 接口）：

| 平台信号 | 建议级别 |
| --- | --- |
| Android `onTrimMemory`：`TRIM_MEMORY_RUNNING_MODERATE`、`TRIM_MEMORY_RUNNING_LOW`、`TRIM_MEMORY_UI_HIDDEN`、`TRIM_MEMORY_BACKGROUND` | MODERATE |
| Android `onTrimMemory`：`TRIM_MEMORY_RUNNING_CRITICAL`、`TRIM_MEMORY_MODERATE`、`TRIM_MEMORY_COMPLETE`；`onLowMemory` | CRITICAL |
| iOS/macOS `DispatchSource.makeMemoryPressureSource`（`DISPATCH_SOURCE_TYPE_MEMORYPRESSURE`）`.warning` | MODERATE |
| 同上 `.critical`；UIKit `didReceiveMemoryWarning` / `UIApplication.didReceiveMemoryWarningNotification` | CRITICAL |

Android 的级别是数值，不按大小单调对应（`UI_HIDDEN`=20 大于 `RUNNING_CRITICAL`=15），应按上表逐值映射，未知的新值按 CRITICAL 处理；较新的 Android 已弃用其余级别，实际多半只收到 `UI_HIDDEN` 与 `BACKGROUND`。
Network Extension 进程没有 UIKit 内存警告，用 dispatch 内存压力源；它的内存上限很低，收到 `.warning` 时即可考虑直接请求 CRITICAL。

## 调用和事件契约

start/stop 成功时写入非零 operation ID，失败时写零且不触发事件。事件按 `kind` 区分操作完成与运行时事件（见上文）；只关心操作结果的宿主应忽略 `kind != SOLARIS_EVENT_OPERATION`。ID 在单个 engine 内严格递增；多个调用线程按接纳顺序排列。队列满返回 EBUSY，重复 start（已运行或已有运行请求）也返回 EBUSY，拒绝不会改变请求状态。

事件在控制 owner 线程执行，不会在提交调用栈内直接调用，但可能在另一线程的 start/stop 返回前到达。宿主必须在提交前准备好回调上下文，不能假设“API 返回后事件才可能出现”。event 指针借用到回调返回，拷贝整个结构体即可独立保存。

回调允许提交下一操作与读取 snapshot；`flush`、`destroy` 会等待 owner，因此从本 engine 的控制回调或 I/O 回调内调用返回 EDEADLOCK，并保持对象有效。不要让回调等待其宿主线程中的 flush/destroy，否则宿主自行造成循环等待。

回调可选；未安装时仍记录完成状态，flush 与 `solaris_engine_get_info` 可用于无事件宿主，监听状态可从控制快照轮询。engine info 只保留最近完成结果，若需要每个操作结果应安装事件回调或 typed callback。

内部异步操作允许乱序完成，`completed_operations` 是完成数量，`last_operation_id` 是最近完成的 ID，不保证递增。
有界窗口为 `command_capacity + 1`，乱序结果也占用窗口直到之前的操作完成；即使普通命令队列有空位，也可能返回 EBUSY。
完成屏障使用连续完成水位，且覆盖结果回调、通用事件和 owned context 的清理。
`cancel` 成功表示已请求取消；若操作已发布配置，最终事件仍携带实际 `config_revision`，不能将取消当作回滚。

## 完成屏障与销毁

`flush(engine, timeout_ms, ...)` 等待调用入口时已接受的控制命令及这些命令的回调全部返回。后续提交的操作不属于该屏障，需要再 flush；成功只是完成屏障，不代替具体操作状态。零超时为轮询，`SOLARIS_TIMEOUT_INFINITE` 无限等待，超时不取消操作。

destroy 是独占的宿主生命周期操作：宿主先停止其他 API 调用，再销毁。已经执行的回调允许完成；仍在队列中的操作收到 ECANCELLED，各自恰好一次。成功返回后不得再使用 engine，宿主此时才可释放回调上下文；NULL destroy 成功。

## 示例

```c
#include <solaris/core.h>
#include <stddef.h>

int use_core(void) {
    solaris_engine_t *engine = NULL;
    solaris_error_t error;
    uint64_t operation;
    solaris_status_t rc = solaris_engine_create(NULL, NULL, &engine, &error);
    if (rc != SOLARIS_OK) return 1;
    rc = solaris_engine_start(engine, &operation, &error);
    if (rc == SOLARIS_OK) rc = solaris_engine_flush(engine, 5000, &error);
    if (rc == SOLARIS_OK) rc = solaris_engine_stop(engine, &operation, &error);
    if (rc == SOLARIS_OK) rc = solaris_engine_flush(engine, 5000, &error);
    solaris_status_t cleanup = solaris_engine_destroy(engine, NULL);
    return rc == SOLARIS_OK && cleanup == SOLARIS_OK ? 0 : 1;
}
```

带事件的可构建版本见 [minimal_host.c](../../examples/minimal_host.c)，完整契约见 [engine.h](../../include/solaris/engine.h)。独立 flush 不等待持续运行的网络通道；先提交 stop 再 flush 才是全部 I/O 资源与回调的停止屏障。

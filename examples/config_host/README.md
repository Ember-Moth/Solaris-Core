# C configuration host

This console host uses only `<solaris/core.h>` and the C11 standard library. It
loads a Solaris Conf v1 file, starts the runtime and applies the configuration
(prepare and commit as one operation) before reporting `ready`. It does not change system proxy settings,
routes, DNS or TUN devices. The supplied configuration listens only on loopback.

Build the installed example directory with the relocated SDK prefix:

```sh
cmake -S . -B build -DCMAKE_PREFIX_PATH=/path/to/solaris-sdk
cmake --build build
./build/solaris_config_host config_host.conf --ephemeral
```

On Windows, use the configuration subdirectory if needed and put the SDK `bin`
directory on `PATH`. No repository checkout or internal headers are required.

`--ephemeral` explicitly overrides the enabled listeners to ephemeral ports;
reported metadata includes the configured, requested and actual ports. Without
it, the sample uses ports 7890 and 7891. Remove a `[Listener]` entry to disable it;
configuration port zero is rejected. `status` reads the active configuration from
one control snapshot: each listener reports the module name in `type`, its `state`
(1 active, 2 failed) and the failure `error`; `events` counts the runtime events
(listener failures, health-driven selection changes) the core has delivered. `--workers N` selects 1–32 I/O workers. `--trust CA.pem` (at most 4 MiB)
adds CAs for configured TLS proxies and HTTPS probes to the operating system's trust
store, which is trusted by default when the library has the `tls_system_roots`
module; without that module the PEM is the only trust. `--check` performs offline compilation only, without proving
that trust material or listener resources can be prepared.

Commands are read from standard input; paths and names can be quoted. Each command
prints one JSON result. Examples:

```text
nodes
status
select Route DIRECT
mode rule
probe DIRECT http://127.0.0.1:8080/health 3000
connections
traffic
logs
load config_host_reload.conf
close all
stop
start
quit
```

Use `close GENERATION ID` for one connection. Read log pages with `logs CURSOR`.
A failed `load` keeps the active configuration and the saved restart filename.
`start` reapplies that file after a stop. Existing TCP/UDP connections retain their
original plan across successful updates.

Commands are serialized on the console thread for clarity. SDK callbacks only
copy results; the host waits for the operation and callback barrier before
reusing their storage. A host-side wait timeout requests cancellation and still
drains the operation before releasing its callback context. EOF and `quit` both
stop and destroy the engine before the host releases its state.

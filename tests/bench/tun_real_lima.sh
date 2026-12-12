#!/usr/bin/env bash
# Sync and build unprivileged; serialize real-TUN runs with other VM benchmarks.
set -euo pipefail

repo=$(cd -- "$(dirname -- "$0")/../.." && pwd)
vm=solaris-linux
limactl shell "$vm" -- bash -lc '
    set -euo pipefail
    mkdir -p ~/solaris-tunperf
    rsync -a --delete --exclude "/build*" --exclude "/.git" --exclude "__pycache__" "$1/" ~/solaris-tunperf/
    cd ~/solaris-tunperf
    cmake -S . -B build-perf -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DSOLARIS_BUILD_TESTS=OFF -DSOLARIS_BUILD_BENCHMARKS=ON \
      -DCMAKE_C_FLAGS=-Wno-error=format-truncation
    cmake --build build-perf --target solaris_bench_host --parallel 3
' bash "$repo" >&2

python3 -c 'import fcntl,subprocess,sys; f=open(sys.argv[1],"w"); fcntl.flock(f,fcntl.LOCK_EX); sys.exit(subprocess.call(sys.argv[2:]))' \
    /tmp/solaris-bench.lock limactl shell "$vm" -- bash -lc '
    set -euo pipefail
    cd ~/solaris-tunperf
    exec sudo -n python3 -B tests/bench/tun_real.py build-perf/tests/bench/solaris_bench_host "$@"
' bash "$@"

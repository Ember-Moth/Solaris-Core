#!/usr/bin/env bash
# Compare a pristine git revision to the current tree after independent builds.
set -euo pipefail

if [[ $# != 2 ]]; then
    echo "Usage: bash $0 BASE_REF OUTPUT.jsonl | --build-only BASE_REF | --measure-only OUTPUT.jsonl" >&2
    exit 2
fi
repo=$(cd -- "$(dirname -- "$0")/../.." && pwd)
vm=solaris-linux
if [[ $1 != --measure-only ]]; then
    base=$1
    if [[ $1 == --build-only ]]; then base=$2; fi
    base=$(git -C "$repo" rev-parse --verify --end-of-options "$base^{commit}")
    git -C "$repo" archive --format=tar "$base" | limactl shell "$vm" -- bash -lc '
    set -euo pipefail
    mkdir -p ~/solaris-tunperf-release-a
    stage=$(mktemp -d "$HOME/solaris-tunperf-release-stage.XXXXXX")
    trap '\''rm -rf -- "$stage"'\'' EXIT
    tar -xf - -C "$stage"
    # Source timestamps from a git archive may predate existing build objects.
    rsync -a --checksum --no-times --delete --exclude "/build*" --exclude "/.git" --exclude "__pycache__" "$stage/" ~/solaris-tunperf-release-a/
' >&2

    limactl shell "$vm" -- bash -lc '
    set -euo pipefail
    mkdir -p ~/solaris-tunperf-release-b
    rsync -a --checksum --no-times --delete --exclude "/build*" --exclude "/.git" --exclude "__pycache__" "$1/" ~/solaris-tunperf-release-b/
    for variant in a b; do
        cd "$HOME/solaris-tunperf-release-$variant"
        tests=OFF
        if [[ $variant == b ]]; then tests=ON; fi
        cmake -S . -B build-perf -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
          -DSOLARIS_BUILD_TESTS="$tests" -DSOLARIS_BUILD_BENCHMARKS=ON \
          -DCMAKE_C_FLAGS=-Wno-error=format-truncation
        cmake --build build-perf --target solaris_bench_host --parallel 4
    done
' bash "$repo" >&2
fi
if [[ $1 == --build-only ]]; then exit 0; fi

python3 -c 'import fcntl,subprocess,sys; f=open(sys.argv[1],"w"); fcntl.flock(f,fcntl.LOCK_EX); sys.exit(subprocess.call(sys.argv[2:]))' \
    /tmp/solaris-bench.lock limactl shell "$vm" -- bash -s > "$2" <<'MEASURE'
set -euo pipefail
base=$HOME/solaris-tunperf-release-a
cd "$HOME/solaris-tunperf-release-b"
host=build-perf/tests/bench/solaris_bench_host
profile=$(mktemp -d "$PWD/build-perf/tun-release-perf.XXXXXX")
failed=0
sudo -n true

bench() {
    if ! sudo -n python3 -B tests/bench/tun_real.py "$@"; then
        failed=1
    fi
}

compare=("$base/$host" --compare-host "$PWD/$host" --mtus 1500,9000 --repeats 5)
bench "${compare[@]}" --label release/bulk --stacks lwip,system --flows 1,8 --directions upload,download --mib 256
probe=("${compare[@]}" --stacks lwip --flows 1 --directions download --loss-probe)
bench "${probe[@]}" --label release/no-drop --idle-seconds 5
bench "${probe[@]}" --label release/drop --drop-first
bench "$host" --label release/profile --mtus 1500 --flows 1 --directions download --stacks lwip \
    --mib 1024 --repeats 1 --perf-dir "$profile"
printf 'perf data: %s\n' "$profile" >&2
exit "$failed"
MEASURE

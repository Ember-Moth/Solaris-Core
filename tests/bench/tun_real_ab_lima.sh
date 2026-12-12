#!/usr/bin/env bash
# Build each throwaway prototype in its own tree, then run the privileged matrix.
set -euo pipefail

usage() {
    echo "Usage: bash $0 [--measure-only] OUTPUT.jsonl [VARIANT...] | --build-only [VARIANT...]" >&2
    exit 2
}
[[ $# -gt 0 && $1 != --help ]] || usage
repo=$(cd -- "$(dirname -- "$0")/../.." && pwd)
vm=solaris-linux
mode=$1
shift
case $mode in
    --build-only) ;;
    --measure-only) [[ $# -gt 0 ]] || usage; output=$1; shift ;;
    --*) usage ;;
    *) output=$mode ;;
esac
variants=(window-256k window-1m mss-8940 no-timestamps no-rx-checksum cwnd-peer)
if [[ $# -gt 0 ]]; then variants=("$@"); fi
for variant in "${variants[@]}"; do
    if [[ ! $variant =~ ^[a-z0-9][a-z0-9-]*$ || ! -f "$repo/tests/bench/lwip-prototypes/$variant.patch" ]]; then
        echo "Unknown prototype: $variant" >&2
        exit 2
    fi
done

if [[ $mode != --measure-only ]]; then
limactl shell "$vm" -- bash -c 'exec bash -s -- "$@"' bash "$repo" "${variants[@]}" >&2 <<'BUILD'
set -euo pipefail
repo=$1
shift
for name in baseline "$@"; do
    dir=$HOME/solaris-tunperf-proto-$name
    mkdir -p "$dir"
    rsync -a --delete --exclude '/build*' --exclude '/.git' --exclude '__pycache__' "$repo/" "$dir/"
    cd "$dir"
    if [[ $name != baseline ]]; then
        patch --batch --fuzz=0 -p1 < "tests/bench/lwip-prototypes/$name.patch"
    fi
    cmake -S . -B build-perf -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DSOLARIS_BUILD_TESTS=OFF -DSOLARIS_BUILD_BENCHMARKS=ON \
      -DCMAKE_C_FLAGS=-Wno-error=format-truncation
    cmake --build build-perf --target solaris_bench_host --parallel 4
done
BUILD
fi

if [[ $mode == --build-only ]]; then
    exit 0
fi

python3 -c 'import fcntl,subprocess,sys; f=open(sys.argv[1],"w"); fcntl.flock(f,fcntl.LOCK_EX); sys.exit(subprocess.call(sys.argv[2:]))' \
    /tmp/solaris-bench.lock limactl shell "$vm" -- bash -c 'exec bash -s -- "$@"' bash "${variants[@]}" > "$output" <<'MEASURE'
set -euo pipefail
cd "$HOME/solaris-tunperf-proto-baseline"
host=build-perf/tests/bench/solaris_bench_host
profile=$(mktemp -d "$PWD/build-perf/tun-ab-perf.XXXXXX")
failed=0
sudo -n true

bench() {
    if ! sudo -n python3 -B tests/bench/tun_real.py "$host" --stacks lwip "$@"; then
        failed=1
    fi
}

# Sample separately so profiled throughput never enters a normal A/B cell.
bench --label baseline/profile --mtus 1500 --flows 1 --mib 1024 --repeats 1 --perf-dir "$profile"
for name in "$@"; do
    variant="$HOME/solaris-tunperf-proto-$name/$host"
    pending=262144
    if [[ $name == window-1m || $name == window-256k ]]; then
        pending=1048576
    fi
    common=(--mtus 1500,9000 --repeats 5 --pending-byte-limit "$pending" --compare-host "$variant")
    bench --label "$name/bulk" "${common[@]}" --directions upload,download --flows 1,8 --mib 256
    if [[ $name == window-* || $name == cwnd-peer ]]; then
        probe=("${common[@]}" --directions download --flows 1 --loss-probe)
        bench --label "$name/no-drop" "${probe[@]}"
        bench --label "$name/drop" "${probe[@]}" --drop-first --idle-seconds 2
    fi
done
printf 'perf data: %s\n' "$profile" >&2
exit "$failed"
MEASURE

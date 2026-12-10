#!/bin/bash
# A/B timing of git refs in one job: each ref x compiler is built in its own
# worktree, then the verify and field benches run interleaved, round by
# round, on one pinned core. Compare ratios only within one run: runners of
# one label differ (Neoverse-N2 or -V3 under ubuntu-24.04-arm).
#
#   AB_REFS="origin/main HEAD" AB_CCS="gcc clang" AB_ROUNDS=5 bk/lab/ab.sh
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
REFS=${AB_REFS:-"origin/main HEAD"}
CCS=${AB_CCS:-${CC:-cc}}
ROUNDS=${AB_ROUNDS:-5}
CFLAGS=${CFLAGS:--O2}
WORK=${RUNNER_TEMP:-/tmp}/bk-ab
PIN=""
command -v taskset >/dev/null && PIN="taskset -c 1"
rm -rf "$WORK"; mkdir -p "$WORK"
git worktree prune

echo "cpu: $( (sysctl -n machdep.cpu.brand_string 2>/dev/null) || lscpu | grep -m1 '^Model name' | cut -d: -f2- | sed 's/^ *//')"
V=()
for ref in $REFS; do
    sha=$(git rev-parse --short "$ref")
    for cc in $CCS; do
        v="${ref//\//_}-$cc"
        git worktree add -q --detach "$WORK/$v" "$sha"
        cp bk/perf/verify_bench_main.c bk/perf/fe_bench_main.c "$WORK/$v/bk/perf/"
        echo "build $v ($sha, $($cc --version | head -1))"
        (cd "$WORK/$v/bk" && make CC="$cc" CFLAGS="$CFLAGS" check >"$WORK/$v.build" 2>&1 &&
            make CC="$cc" CFLAGS="$CFLAGS" build/verify_bench build/fe_bench >>"$WORK/$v.build" 2>&1) ||
            { tail -30 "$WORK/$v.build"; exit 1; }
        V+=("$v")
    done
done

export BK_BENCH_ASM_ONLY=1
for r in $(seq 1 "$ROUNDS"); do
    for v in "${V[@]}"; do
        $PIN "$WORK/$v/bk/build/verify_bench" 20 5 >"$WORK/$v.vb.$r"
        $PIN "$WORK/$v/bk/build/fe_bench" >"$WORK/$v.fe.$r"
    done
done

# Per variant: median over rounds of secp and bk parse+verify, their ratio,
# and the asm field timings.
printf "\n%-28s %9s %9s %7s %7s %7s %8s %8s\n" variant "secp us" "bk us" ratio mul sqr inv sqrt
for v in "${V[@]}"; do
    for r in $(seq 1 "$ROUNDS"); do
        s=$(awk '/^secp256k1 \(BIP 340\)/ {print $(NF-2)}' "$WORK/$v.vb.$r")
        b=$(awk '/^bk511 8x64 asm/ {print $(NF-2)}' "$WORK/$v.vb.$r")
        f=$(awk '/^bk511 8x64 asm/ {print $4, $5, $6, $7}' "$WORK/$v.fe.$r")
        echo "$s $b $(echo "$s $b" | awk '{printf "%.4f", $2/$1}') $f"
    done | sort -k3 -n | awk -v v="$v" -v n="$ROUNDS" '
        { s[NR]=$1; b[NR]=$2; q[NR]=$3; m[NR]=$4; sq[NR]=$5; iv[NR]=$6; sr[NR]=$7 }
        END { k=int((n+1)/2); printf "%-28s %9.2f %9.2f %7.4f %7.2f %7.2f %8.1f %8.1f\n", v, s[k], b[k], q[k], m[k], sq[k], iv[k], sr[k] }'
done
echo "(median round by ratio; field ns from that round)"

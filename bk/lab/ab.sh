#!/bin/bash
# A/B timing of git refs in one job: each ref x compiler is built in its own
# worktree, then the verify and field benches run interleaved, round by
# round, on one pinned core. Compare ratios only within one run: runners of
# one label differ (Neoverse-N2 or -V3 under ubuntu-24.04-arm).
#
#   AB_REFS="origin/main HEAD" AB_CCS="gcc clang" AB_ROUNDS=5 bk/lab/ab.sh
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
# Refs: $AB_REFS, else bk/lab/ab_refs (one per line), else main against HEAD.
DEF="origin/main HEAD"
[ -f bk/lab/ab_refs ] && DEF=$(grep -v '^#' bk/lab/ab_refs | tr '\n' ' ')
REFS=${AB_REFS:-$DEF}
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
        [ -d "$WORK/$v" ] && v="$v-2"  # the same ref twice: an A/A check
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
# Alternate the variant order each round: on some runners the first or
# last binary of a round runs a few percent slow.
for r in $(seq 1 "$ROUNDS"); do
    ORDER=("${V[@]}")
    if [ $((r % 2)) -eq 0 ]; then ORDER=(); for ((x=${#V[@]}-1; x>=0; x--)); do ORDER+=("${V[$x]}"); done; fi
    for v in "${ORDER[@]}"; do
        $PIN "$WORK/$v/bk/build/verify_bench" 20 5 >"$WORK/$v.vb.$r"
        $PIN "$WORK/$v/bk/build/fe_bench" >"$WORK/$v.fe.$r"
    done
done

# Per variant: median over rounds of secp and bk parse+verify, their ratio,
# and the asm field timings.
printf "\n%-28s %9s %9s %7s %7s %7s %8s %8s %9s %7s\n" variant "secp us" "bk us" ratio mul sqr inv sqrt "383 us" "383 r"
for v in "${V[@]}"; do
    for r in $(seq 1 "$ROUNDS"); do
        s=$(awk '/^secp256k1 \(BIP 340\)/ {print $(NF-2)}' "$WORK/$v.vb.$r")
        b=$(awk '/^bk511 8x64 asm/ {print $(NF-2)}' "$WORK/$v.vb.$r")
        f=$(awk '/^bk511 8x64 asm/ {print $4, $5, $6, $7}' "$WORK/$v.fe.$r")
        c=$(awk '/^bk383/ {print $(NF-2)}' "$WORK/$v.vb.$r")
        echo "$s $b $(echo "$s $b" | awk '{printf "%.4f", $2/$1}') $f $c $(echo "$s ${c:-0}" | awk '{printf "%.4f", $2/$1}')"
    done | sort -k3 -n | awk -v v="$v" -v n="$ROUNDS" '
        { s[NR]=$1; b[NR]=$2; q[NR]=$3; m[NR]=$4; sq[NR]=$5; iv[NR]=$6; sr[NR]=$7; c[NR]=$8; cr[NR]=$9 }
        END { k=int((n+1)/2); printf "%-28s %9.2f %9.2f %7.4f %7.2f %7.2f %8.1f %8.1f %9.2f %7.4f\n", v, s[k], b[k], q[k], m[k], sq[k], iv[k], sr[k], c[k], cr[k] }'
done
echo "(median round by ratio; field ns from that round)"

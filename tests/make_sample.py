#!/usr/bin/env python3
"""Generate harmless SYNTHETIC samples to test cfgx (no real malware).
Uses RFC 5737 documentation IPs and made-up domains."""
import os

cfg = (
    b"AsyncClient\x00" + "Async RAT".encode("utf-16le") + b"\x00\x00"
    + b"203.0.113.42:4444\x00"
    + b"https://panel.lab-test.xyz/gate.php\x00"
    + "backup.lab-test.top".encode("utf-16le") + b"\x00\x00"
    + b"aes key\x00"
    + b"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\x00"
)
os.makedirs("samples", exist_ok=True)
pad = os.urandom(512)
open("samples/plain.bin", "wb").write(pad + cfg + pad)
xored = bytes(b ^ 0x5A for b in cfg)
open("samples/xor5a.bin", "wb").write(pad + xored + pad)
print("wrote samples/plain.bin and samples/xor5a.bin")

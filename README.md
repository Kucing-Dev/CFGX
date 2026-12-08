# CFGX v0.2 — Malware Config Extractor Framework (C3)

Static config extractor for RAT / stealer samples. Pulls **C2 IPs, URLs, domains and
crypto-key candidates** out of a sample *without executing it*.

## Build & run
```
c3c build            # target C3 0.7.x
./build/cfgx samples/xor5a.bin
./build/cfgx sample.bin --json --min-conf 60
./build/cfgx sample.bin --rc4-key secret --xor-key 5a3c
```
Generate harmless test samples: `python3 tests/make_sample.py`

## Pipeline
1. **raw** — ASCII + UTF-16LE string carving
2. **xor-byte** — brute force all 255 single-byte keys (in place, restored after)
3. **xor-key** — optional repeating XOR key (`--xor-key HEX`)
4. **rc4** — optional RC4 key (`--rc4-key TEXT`)

Each layer feeds the same classifier (IPv4[:port], URL, domain, hex/base64 keys) and
the family matcher. Key candidates get higher confidence when a keyword
(`key`, `pass`, `secret`, `aes`, ...) sits nearby.

## Layout
```
src/types.c3     Finding / Kind / Layer / Options
src/util.c3      helpers, entropy, parsing
src/crypto.c3    xor / xor-key / rc4 (in place)
src/scanner.c3   string carving + IOC classifier
src/family.c3    family registry (MARKERS table, extend it here)
src/ui.c3        modern terminal UI (truecolor, badges, bars, sparkline)
src/report.c3    UI report + JSON output
src/main.c3      CLI + layer pipeline
```

## Extending
- New family: add rows to `MARKERS` and the name to `NAMES` in `family.c3`.
  Marker strings shipped are heuristics — confirm them against your own samples.
- New decoder layer: add a `Layer` enum value, an in-place transform in `crypto.c3`, call `scanner::scan` in `main.c3`.

## Notes
- IOCs are **defanged** in the terminal (`hxxp`, `[.]`); `--json` and `--refang` give raw values.
- Private/reserved IPv4 ranges are dropped unless `--private`.
- Never executes the sample. Still, handle samples only inside your isolated lab.

## v0.2
- New UI: gradient ASCII banner, panel layout, risk gauge + verdict.
- Sharper detection: Telegram bot tokens, Discord webhooks, dynamic-DNS / ngrok domains,
  crypto wallet addresses, base64-hidden strings, noise filter for library domains,
  Android permission / stealer / persistence / evasion behavior indicators (`src/behavior.c3`).
- `tools/scan_apk.sh sample.apk` extracts an APK and scans dex / manifest / assets / res/raw / .so.
- `--min-conf 40` = deep mode (weak TLDs, low-confidence candidates).

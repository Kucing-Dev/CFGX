<div align="center">

```
 ██████╗███████╗ ██████╗ ██╗  ██╗
██╔════╝██╔════╝██╔════╝ ╚██╗██╔╝
██║     █████╗  ██║  ███╗ ╚███╔╝ 
██║     ██╔══╝  ██║   ██║ ██╔██╗ 
╚██████╗██║     ╚██████╔╝██╔╝ ██╗
 ╚═════╝╚═╝      ╚═════╝ ╚═╝  ╚═╝
```

**Malware Config Extractor Framework** written in [C3](https://c3-lang.org)

Static extraction of C2 endpoints, tokens, keys and behavior indicators from RAT / stealer samples, without ever executing them.

![language](https://img.shields.io/badge/language-C3-5c7cfa) ![type](https://img.shields.io/badge/analysis-static-2f9e44) ![version](https://img.shields.io/badge/version-0.5-7048e8)

</div>

---

> ⚠️ **For defensive analysis only.** Use CFGX for research, threat intelligence and CTF labs inside an isolated environment (sandbox VM, no network or host-only). CFGX never executes a sample, it only reads it as raw bytes. Do not commit real malware samples to this repository.

## Features

**IOC extraction**
- IPv4 (with port), URLs and C2 domains
- Dynamic DNS / tunnel domains (duckdns, no-ip, ngrok, trycloudflare) get higher confidence
- Telegram bot tokens and Discord webhooks
- Crypto wallet addresses (ETH, BTC)
- Encryption key candidates (32/64-char hex and base64); confidence goes up when words like `key`, `aes` or `secret` appear nearby

**Decoding layers**
- ASCII and UTF-16LE strings (.NET and Windows strings)
- Hidden base64 payloads, decoded and re-scanned
- Single-byte XOR brute force (255 keys)
- **Automatic repeating-key XOR recovery** (key length 2-32): known-plaintext attacks on the DOS stub (`This program cannot be run in DOS mode`, finds XOR-encoded PE payloads) and on `http://` / `https://`, plus detection of the key pattern left behind by zero padding. Recovered keys are printed aligned to file offset 0 and can be reused with `--xor-key`
- Repeating XOR and RC4 with a key you supply

**Analysis**
- Family detection through marker strings: AsyncRAT, Quasar, Pulsar, Remcos, njRAT, RedLine, Raccoon, AgentTesla, Lumma
- ~37 behavior indicators: credential theft, persistence, anti-VM, reverse shells, ransomware, dangerous Android permissions
- Risk score 0–100 with `LOW SIGNAL`, `SUSPICIOUS`, `LIKELY MALICIOUS`, `HIGH RISK` verdicts
- File format detection (PE, ELF, DEX, APK/ZIP) and an entropy map
- **PE parser (EXE/DLL):** sections with per-section entropy and R/W/X flags, imports with capability combinations (network, process injection, runtime API resolution, persistence, crypto, anti-debugging, input capture), resources (RCDATA and embedded PE/ZIP/ELF payloads), overlay, compile timestamp, Authenticode presence and packing indicators (UPX/ASPack/VMProtect section names, high-entropy sections, tiny import table, entry point oddities)
- Findings in PE files are annotated with where they live (section, resource, overlay)
- **.NET metadata parser:** CLR header, metadata streams, `#US` user strings (scanned for C2/tokens/keys even when shorter than a normal string run), `#Strings` heap, the ManifestResource table with named managed resources (each scanned separately, with embedded PE/ZIP/ELF and high-entropy payload flags), assembly name, type and method counts, obfuscator signatures (ConfuserEx, SmartAssembly, Dotfuscator, Eazfuscator, Agile.NET, ...) and a "strings are probably encrypted" hint
- Noise filter for common library domains

**Output**
- Panel-style terminal UI with an ASCII banner and colors
- IOCs are defanged by default (`hxxp`, `[.]`)
- JSON mode for automation

## Installation

Requires the C3 compiler **0.7.x** (`c3c`). Install it from [c3-lang.org](https://c3-lang.org), then:

```bash
git clone https://github.com/Kucing-Dev/CFGX.git
cd CFGX
c3c build
```

The binary is written to `build/cfgx`.

## Usage

```bash
./build/cfgx <sample> [options]
```

Show the help menu:

```bash
./build/cfgx --help
```

Running `./build/cfgx` without a sample also prints the help menu.

### Options

| Option | Description |
|---|---|
| `--json` | JSON output, raw values (not defanged) |
| `--refang` | Show raw IOCs in the terminal |
| `--no-color` | Plain output without colors |
| `--private` | Keep private/reserved IPv4 ranges |
| `--min-conf N` | Minimum confidence 0–100 (default `50`, use `40` for deep mode) |
| `--no-xor` | Skip single-byte XOR brute force (faster) |
| `--xor-key HEX` | Also try a repeating XOR key, e.g. `5a3c` |
| `--rc4-key TEXT` | Also try RC4 decryption with this key |
| `-h`, `--help` | Show the help menu |

### Examples

```bash
./build/cfgx sample.exe                       # standard scan
./build/cfgx sample.elf --min-conf 40         # deep mode
./build/cfgx sample.bin --json > result.json  # machine-readable output
./build/cfgx sample.bin --rc4-key secret --xor-key 5a3c
```

### APK (Android)

An APK is a ZIP archive, so extract it first to make the strings in `classes.dex` readable:

```bash
unzip sample.apk -d out/
./build/cfgx out/classes.dex
./build/cfgx out/AndroidManifest.xml
./build/cfgx out/assets/FILENAME
```

Also check `classes2.dex`, `res/raw/` and `lib/*.so`. `unzip` only unpacks files and never runs anything.

## How it works

```
sample ──► raw strings ──► base64 decode ──► IOC classifier ──┐
              │                                               ├──► verdict + report
              ├─► XOR single byte (brute force) ──► classify ─┤
              ├─► repeating XOR (optional)      ──► classify ─┤
              └─► RC4 (optional)                ──► classify ─┘
```

Every layer feeds the same classifier (IP, URL, domain, token, wallet, key), family matcher and behavior matcher. XOR and RC4 transforms run in place and are restored after scanning.

## Project layout

```
src/types.c3      Finding, Kind, Layer, Options
src/util.c3       helpers, entropy, parsing, format detection
src/crypto.c3     xor / xor-key / rc4 (in place)
src/xorauto.c3    automatic repeating-key XOR recovery
src/scanner.c3    string carving + IOC classifier
src/family.c3     malware family registry (MARKERS table)
src/behavior.c3   behavior indicator table (BEHS)
src/pe.c3         PE parser (sections, imports, resources, overlay, packing hints)
src/dotnet.c3     .NET metadata parser (#US strings, managed resources, obfuscator hints)
src/ui.c3         terminal UI (banner, panels, gauges, sparkline)
src/report.c3     terminal report and JSON output
src/main.c3       CLI and layer pipeline
```

## Extending

**New family:** add a row to `MARKERS` and its name to `NAMES` in `src/family.c3`.

```c3
{ "FamilyName", "rat", "marker-string", 3 },
```

**New behavior indicator:** add a row to `BEHS` in `src/behavior.c3`.

```c3
{ "stealer", "Label shown in report", "string to search for", 3 },
```

The bundled marker strings are heuristics. Check them against samples and threat reports you trust before relying on them.

**New decoding layer:** add a value to the `Layer` enum, write the in-place transform in `src/crypto.c3`, then call `scanner::scan` from `src/main.c3`.

## Accuracy controls

- For .NET samples, only the `#US` user-string heap and the managed resources are scanned for IOCs; code, `#Strings`, `#Blob` and the other metadata are ignored (they hold type names and version numbers, not config).
- IPv4 candidates with leading zeros or version-like shapes (`4.2.0.1`, `1.7.3.0`, addresses ending in `.0`) are dropped unless they carry a port or come from a URL; bare IPs found only in XOR-decoded layers are dropped too.
- Costura.Fody resources (`costura.*.dll.compressed`) are labelled as embedded dependencies, and are not scanned or XOR-brute-forced (they are compressed data).
- Domain candidates must use consistent letter case and have a non-TLD label of 3+ characters; bare domains found only in XOR-decoded layers must be 8+ characters.
- The risk score counts only findings with confidence >= 75, and every component is capped.

## Limitations

- Analysis is static and heuristic. Encryption keys in the output are **candidates only**; verify them manually.
- Packed samples (UPX, ConfuserEx, Themida, VMProtect) must be unpacked first.
- AES-encrypted configs whose key is derived inside the code are not supported; that needs a dedicated per-family decoder.
- Runtime-built strings (stack strings) and string obfuscators are not readable.
- XOR brute force and key recovery are limited to files up to 16 MB.
- Automatic key recovery needs a known-plaintext crib or zero padding; keys longer than 32 bytes, or data without those hints, are not recovered. Rolling or position-dependent XOR schemes are not covered.
- The risk score is a rough estimate, not a verdict.

## Contributing

Issues and pull requests are welcome, especially new family markers, behavior indicators and per-family decoders. Include sample hashes (SHA-256), not the samples themselves.

## License

MIT. See the `LICENSE` file.

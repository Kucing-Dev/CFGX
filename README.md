<div align="center">
 
```
 ██████╗███████╗ ██████╗ ██╗  ██╗
██╔════╝██╔════╝██╔════╝ ╚██╗██╔╝
██║     █████╗  ██║  ███╗ ╚███╔╝ 
██║     ██╔══╝  ██║   ██║ ██╔██╗ 
╚██████╗██║     ╚██████╔╝██╔╝ ██╗
 ╚═════╝╚═╝      ╚═════╝ ╚═╝  ╚═╝
```
 
**Malware Config Extractor Framework** ditulis dengan [C3](https://c3-lang.org)
 
Ekstraksi statis C2, token, kunci, dan indikator perilaku dari sampel RAT / stealer, tanpa mengeksekusinya.
 
![language](https://img.shields.io/badge/language-C3-5c7cfa) ![type](https://img.shields.io/badge/analysis-static-2f9e44) ![version](https://img.shields.io/badge/version-0.2-7048e8)
 
</div>
 
---
 
> ⚠️ **Hanya untuk analisis defensif.** Gunakan CFGX untuk riset, threat intelligence, dan lab CTF di lingkungan yang terisolasi (VM sandbox, tanpa jaringan atau host-only). CFGX tidak pernah menjalankan sampel, hanya membacanya sebagai byte. Jangan meng-commit sampel malware asli ke repositori ini.
 
## Fitur
 
**Ekstraksi IOC**
- IPv4 (dengan port), URL, dan domain C2
- Domain DDNS / tunnel (duckdns, no-ip, ngrok, trycloudflare) dengan confidence lebih tinggi
- Telegram bot token dan Discord webhook
- Alamat wallet kripto (ETH, BTC)
- Kandidat kunci enkripsi (hex 32/64 karakter dan base64), confidence naik jika ada kata seperti `key`, `aes`, atau `secret` di dekatnya
 
**Layer decoding**
- String ASCII dan UTF-16LE (string .NET dan Windows)
- Payload base64 tersembunyi, di-decode lalu dipindai ulang
- Brute-force XOR 1 byte (255 kunci)
- XOR berulang dan RC4 dengan kunci yang kamu berikan
 
**Analisis**
- Deteksi keluarga lewat string penanda: AsyncRAT, Quasar, Remcos, njRAT, RedLine, Raccoon, AgentTesla, Lumma
- ~37 indikator perilaku: pencurian kredensial, persistence, anti-VM, reverse shell, ransomware, izin Android berbahaya
- Skor risiko 0–100 dengan label `LOW SIGNAL`, `SUSPICIOUS`, `LIKELY MALICIOUS`, `HIGH RISK`
- Deteksi format file (PE, ELF, DEX, APK/ZIP) dan peta entropi
- Filter noise untuk domain library umum
 
**Output**
- Tampilan terminal berpanel dengan banner ASCII dan warna
- IOC di-defang secara default (`hxxp`, `[.]`)
- Mode JSON untuk otomasi
 
## Instalasi
 
Butuh compiler C3 versi **0.7.x** (`c3c`). Pasang dari [c3-lang.org](https://c3-lang.org), lalu:
 
```bash
git clone https://github.com/Kucing-Dev/CFGX.git
cd CFGX
c3c build
```
 
Hasil build ada di `build/cfgx`.
 
## Penggunaan
 
```bash
./build/cfgx <sampel> [opsi]
```
 
Menampilkan menu bantuan:
 
```bash
./build/cfgx --help
```
 
Menjalankan `./build/cfgx` tanpa sampel juga menampilkan bantuan.
 
### Opsi
 
| Opsi | Fungsi |
|---|---|
| `--json` | Output JSON, nilai mentah (tidak di-defang) |
| `--refang` | Tampilkan IOC mentah di terminal |
| `--no-color` | Output polos tanpa warna |
| `--private` | Sertakan IP private/reserved |
| `--min-conf N` | Confidence minimum 0–100 (default `50`, pakai `40` untuk deep mode) |
| `--no-xor` | Lewati brute-force XOR (lebih cepat) |
| `--xor-key HEX` | Coba kunci XOR berulang, contoh `5a3c` |
| `--rc4-key TEKS` | Coba dekripsi RC4 dengan kunci ini |
| `-h`, `--help` | Tampilkan bantuan |
 
### Contoh
 
```bash
./build/cfgx sampel.exe                       # scan standar
./build/cfgx sampel.elf --min-conf 40         # deep mode
./build/cfgx sampel.bin --json > hasil.json   # keluaran untuk otomasi
./build/cfgx sampel.bin --rc4-key rahasia --xor-key 5a3c
```
 
### APK (Android)
 
APK adalah file ZIP, jadi isinya harus diekstrak dulu agar string di `classes.dex` terbaca:
 
```bash
unzip sampel.apk -d out/
./build/cfgx out/classes.dex
./build/cfgx out/AndroidManifest.xml
./build/cfgx out/assets/NAMAFILE
```
 
Periksa juga `classes2.dex`, `res/raw/`, dan `lib/*.so`. `unzip` hanya membongkar file, tidak menjalankan apa pun.
 
## Cara kerja
 
```
sampel ──► raw strings ──► base64 decode ──► klasifikasi IOC ──┐
              │                                                ├──► verdict + laporan
              ├─► XOR 1 byte (brute force) ──► klasifikasi ────┤
              ├─► XOR berulang (opsional)  ──► klasifikasi ────┤
              └─► RC4 (opsional)           ──► klasifikasi ────┘
```
 
Setiap layer memakai pengklasifikasi yang sama (IP, URL, domain, token, wallet, kunci), pencocok keluarga, dan pencocok indikator perilaku. Transformasi XOR dan RC4 dilakukan di tempat dan dipulihkan setelah dipindai.
 
## Struktur proyek
 
```
src/types.c3      Finding, Kind, Layer, Options
src/util.c3       helper, entropi, parsing, deteksi format
src/crypto.c3     xor / xor-key / rc4 (in place)
src/scanner.c3    string carving + pengklasifikasi IOC
src/family.c3     registri keluarga malware (tabel MARKERS)
src/behavior.c3   tabel indikator perilaku (BEHS)
src/ui.c3         UI terminal (banner, panel, gauge, sparkline)
src/report.c3     laporan terminal dan keluaran JSON
src/main.c3       CLI dan alur layer
```
 
## Menambah keluarga atau indikator
 
**Keluarga baru:** tambahkan baris ke `MARKERS` dan namanya ke `NAMES` di `src/family.c3`.
 
```c3
{ "NamaKeluarga", "rat", "string-penanda", 3 },
```
 
**Indikator perilaku baru:** tambahkan baris ke `BEHS` di `src/behavior.c3`.
 
```c3
{ "stealer", "Label yang tampil", "string yang dicari", 3 },
```
 
String penanda bawaan masih heuristik. Cocokkan dengan sampel dan laporan threat intel yang kamu percaya sebelum mengandalkannya.
 
**Layer decoding baru:** tambahkan nilai pada enum `Layer`, tulis transformasi in-place di `src/crypto.c3`, lalu panggil `scanner::scan` dari `src/main.c3`.
 
## Batasan
 
- Analisis bersifat statis dan berbasis heuristik. Hasil kunci enkripsi hanyalah **kandidat**, verifikasi manual diperlukan.
- Sampel yang di-pack (UPX, ConfuserEx, Themida, VMProtect) harus di-unpack dulu.
- Config terenkripsi AES yang kuncinya diturunkan di dalam kode belum didukung. Itu butuh decoder khusus per keluarga.
- String yang dibangun saat runtime (stack strings) dan obfuscator string tidak terbaca.
- Brute-force XOR dibatasi untuk file maksimal 16 MB.
- Skor risiko hanya perkiraan kasar, bukan vonis.
 
## Kontribusi
 
Issue dan pull request diterima, terutama untuk penanda keluarga baru, indikator perilaku, dan decoder per keluarga. Sertakan hash sampel (SHA-256), bukan sampelnya.
 
## Lisensi
 
MIT. Lihat berkas `LICENSE`.
 

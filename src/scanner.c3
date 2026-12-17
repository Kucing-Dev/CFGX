module cfgx::scanner;
import cfgx::types, cfgx::util, cfgx::family, cfgx::behavior;

const usz MIN_RUN = 5;

// strong TLDs -> confidence 60, weak/country TLDs -> 45 (hidden unless --min-conf 40)
const String[*] TLDS = {
	"com", "net", "org", "info", "biz", "xyz", "top", "ru", "cn", "io", "cc", "tk", "ml",
	"ga", "cf", "gq", "pw", "su", "me", "to", "ws", "in", "de", "uk", "nl", "fr", "site",
	"online", "club", "live", "shop", "store", "tech", "cloud", "app", "dev", "onion", "icu",
	"vip", "pro", "co", "us", "ca", "eu",
};

const String[*] TLDS_WEAK = {
	"id", "kz", "ua", "by", "tr", "br", "ir", "pk", "ng", "vn", "th", "hk", "tw", "kr", "jp",
	"au", "ch", "se", "pl", "it", "es", "cz", "ro", "bg", "lt", "lv", "ee", "sh", "gg", "ai",
	"la", "li", "st", "tv", "fm", "ly", "mobi", "name", "one", "work", "link", "click", "page",
	"space", "website", "fun", "life", "world", "today", "agency",
};

const String[*] DDNS = {
	"duckdns.org", "no-ip.org", "no-ip.com", "ddns.net", "hopto.org", "zapto.org", "serveo.net",
	"ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "myftp.biz", "sytes.net",
	"servebeer.com", "serveftp.com", "bounceme.net", "redirectme.net", "dynu.net", "webhop.me",
};

const String[*] NOISE = {
	"microsoft.com", "w3.org", "xmlsoap.org", "verisign.com", "digicert.com", "windowsupdate.com",
	"mozilla.org", "mozilla.com", "apache.org", "openssl.org", "gnu.org", "github.com", "google.com",
	"android.com", "googleapis.com", "gstatic.com", "apple.com", "adobe.com", "oracle.com",
	"sun.com", "java.com", "eclipse.org", "ietf.org", "iana.org", "unicode.org", "json.org",
	"xmlpull.org", "slf4j.org", "bouncycastle.org", "jetbrains.com", "kotlinlang.org",
	"crashlytics.com", "app-measurement.com", "sectigo.com", "letsencrypt.org", "globalsign.com",
};

const String[*] KEYWORDS = {
	"key", "pass", "secret", "salt", "aes", "crypt", "token", "wallet", "bitcoin", "btc", "monero", "xmr",
};

// ---- offset filters: used for .NET samples, where code and metadata sections are noise ----
usz[8] g_skip_lo;
usz[8] g_skip_hi;
uint g_nskip;
usz[32] g_allow_lo;
usz[32] g_allow_hi;
uint g_nallow;

fn void skip_range(usz lo, usz hi)
{
	if (g_nskip < 8 && hi > lo)
	{
		g_skip_lo[g_nskip] = lo;
		g_skip_hi[g_nskip] = hi;
		g_nskip++;
	}
}

fn void allow_range(usz lo, usz hi)
{
	if (g_nallow < 32 && hi > lo)
	{
		g_allow_lo[g_nallow] = lo;
		g_allow_hi[g_nallow] = hi;
		g_nallow++;
	}
}

usz[4] g_noxor_lo;
usz[4] g_noxor_hi;
uint g_nnoxor;

// XOR-brute-force results are ignored inside these ranges (e.g. the .NET #US heap)
fn void noxor_range(usz lo, usz hi)
{
	if (g_nnoxor < 4 && hi > lo)
	{
		g_noxor_lo[g_nnoxor] = lo;
		g_noxor_hi[g_nnoxor] = hi;
		g_nnoxor++;
	}
}

fn bool in_noxor(usz off)
{
	for (uint i = 0; i < g_nnoxor; i++)
	{
		if (off >= g_noxor_lo[i] && off < g_noxor_hi[i]) return true;
	}
	return false;
}

// true when an IOC at this file offset must be ignored
fn bool blocked(usz off)
{
	bool skipped = false;
	for (uint i = 0; i < g_nskip; i++)
	{
		if (off >= g_skip_lo[i] && off < g_skip_hi[i]) { skipped = true; }
	}
	if (!skipped) return false;
	for (uint i = 0; i < g_nallow; i++)
	{
		if (off >= g_allow_lo[i] && off < g_allow_hi[i]) return false;
	}
	return true;
}

struct Ctx
{
	Layer layer;
	uint lkey;
	FindingList* out;
	bool priv;
	bool feed;
	bool has_ctx;
	bool in_b64;
	usz ctx_off;
	char[512] wbuf;
	char[384] dbuf;
}

fn void scan(char[] data, Layer layer, uint lkey, FindingList* out, bool priv, bool feed)
{
	scan_at(data, 0, layer, lkey, out, priv, feed);
}

// like scan(), but offsets are reported relative to `base` (file offset of data[0])
fn void scan_at(char[] data, usz base, Layer layer, uint lkey, FindingList* out, bool priv, bool feed)
{
	Ctx c;
	c.layer = layer;
	c.lkey = lkey;
	c.out = out;
	c.priv = priv;
	c.feed = feed;
	usz n = util::ulen(data);

	// pass 1: ASCII / UTF-8 runs
	usz i = 0;
	while (i < n)
	{
		if (!util::is_print(data[i])) { i++; continue; }
		usz start = i;
		while (i < n && util::is_print(data[i])) { i++; }
		if (i - start >= MIN_RUN) { handle_run(&c, data[start:i - start], base + start); }
	}

	// pass 2: UTF-16LE runs (.NET strings, Android binary XML)
	i = 0;
	while (i + 3 < n)
	{
		if (util::is_print(data[i]) && data[i + 1] == 0 && util::is_print(data[i + 2]) && data[i + 3] == 0)
		{
			usz start = i;
			usz cnt = 0;
			while (i + 1 < n && util::is_print(data[i]) && data[i + 1] == 0)
			{
				if (cnt < 512) { c.wbuf[cnt] = data[i]; cnt++; }
				i += 2;
			}
			if (cnt >= MIN_RUN) { handle_run(&c, c.wbuf[:cnt], base + start); }
		}
		else
		{
			i++;
		}
	}
}

fn bool has_keyword(char[] run)
{
	foreach (k : KEYWORDS)
	{
		if (util::contains_ci(run, k)) return true;
	}
	return false;
}

fn void handle_run(Ctx* c, char[] run, usz off)
{
	if (c.feed)
	{
		family::feed(run);
		behavior::feed(run);
	}
	if (has_keyword(run))
	{
		c.has_ctx = true;
		c.ctx_off = off;
	}
	usz dist = c.ctx_off;
	if (off >= c.ctx_off) { dist = off - c.ctx_off; } else { dist = c.ctx_off - off; }
	bool near = c.has_ctx && dist < 160;

	usz rl = util::ulen(run);
	usz i = 0;
	while (i < rl)
	{
		while (i < rl && !util::is_tok(run[i])) { i++; }
		usz s = i;
		while (i < rl && util::is_tok(run[i])) { i++; }
		if (i > s) { handle_token(c, run[s:i - s], off + s, near); }
	}
}

fn usz url_prefix(char[] t)
{
	if (util::eq_ci(t.len >= 7 ? t[:7] : t[:0], "http://")) return 7;
	if (util::eq_ci(t.len >= 8 ? t[:8] : t[:0], "https://")) return 8;
	if (util::eq_ci(t.len >= 6 ? t[:6] : t[:0], "tcp://")) return 6;
	if (util::eq_ci(t.len >= 6 ? t[:6] : t[:0], "ssl://")) return 6;
	if (util::eq_ci(t.len >= 5 ? t[:5] : t[:0], "ws://")) return 5;
	if (util::eq_ci(t.len >= 6 ? t[:6] : t[:0], "wss://")) return 6;
	return 0;
}

// Telegram bot token: 8-10 digits ':' 35+ chars  (very common C2/exfil channel)
fn void find_tg_token(Ctx* c, char[] tok, usz off)
{
	usz n = util::ulen(tok);
	for (usz i = 0; i < n; i++)
	{
		if (tok[i] != ':') continue;
		usz d = 0;
		while (d < i && util::is_digit(tok[i - 1 - d])) { d++; }
		if (d < 8 || d > 10) continue;
		usz e = i + 1;
		while (e < n && (util::is_alnum(tok[e]) || tok[e] == '_' || tok[e] == '-')) { e++; }
		if (e - (i + 1) < 35) continue;
		usz start = i - d;
		add(c, Kind.TOKEN, tok[start:e - start], off + start, 95);
		return;
	}
}

fn bool all_alnum(char[] s)
{
	foreach (ch : s)
	{
		if (!util::is_alnum(ch)) return false;
	}
	return true;
}

fn bool is_base58(char[] s)
{
	foreach (ch : s)
	{
		if (!util::is_alnum(ch)) return false;
		if (ch == '0' || ch == 'O' || ch == 'I' || ch == 'l') return false;
	}
	return true;
}

// crypto wallet addresses (clippers / stealers)
fn bool check_wallet(Ctx* c, char[] tok, usz off, bool near)
{
	usz n = util::ulen(tok);
	if (n == 42 && tok[0] == '0' && (tok[1] | 0x20) == 'x' && util::is_hex(tok[2:40]))
	{
		add(c, Kind.WALLET, tok, off, 60);
		return true;
	}
	if (n >= 42 && n <= 62 && util::eq_ci(tok[:3], "bc1") && all_alnum(tok))
	{
		add(c, Kind.WALLET, tok, off, 65);
		return true;
	}
	if (near && n >= 26 && n <= 35 && (tok[0] == '1' || tok[0] == '3') && is_base58(tok))
	{
		add(c, Kind.WALLET, tok, off, 70);
		return true;
	}
	return false;
}

fn int b64val(char ch)
{
	if (ch >= 'A' && ch <= 'Z') return (int)(ch - 'A');
	if (ch >= 'a' && ch <= 'z') return (int)(ch - 'a') + 26;
	if (ch >= '0' && ch <= '9') return (int)(ch - '0') + 52;
	if (ch == '+') return 62;
	if (ch == '/') return 63;
	return -1;
}

// base64 payloads that decode to readable text get re-scanned (hidden C2 strings)
fn void try_b64_payload(Ctx* c, char[] tok, usz off)
{
	if (c.in_b64) return;
	usz n = util::ulen(tok);
	if (n < 16 || n > 500 || n % 4 == 1) return;
	if (!util::is_b64(tok)) return;

	usz out = 0;
	uint acc = 0;
	int bits = 0;
	for (usz i = 0; i < n; i++)
	{
		int v = b64val(tok[i]);
		if (v < 0) return;
		acc = (acc << 6) | (uint)v;
		bits += 6;
		if (bits >= 8)
		{
			bits -= 8;
			if (out >= 384) { break; }
			c.dbuf[out] = (char)((acc >> (uint)bits) & 0xff);
			out++;
		}
	}
	if (out < 8) return;
	usz pr = 0;
	for (usz i = 0; i < out; i++)
	{
		if (util::is_print(c.dbuf[i])) { pr++; }
	}
	if (pr * 100 < out * 92) return;

	Layer saved = c.layer;
	c.layer = Layer.B64;
	c.in_b64 = true;
	handle_run(c, c.dbuf[:out], off);
	c.in_b64 = false;
	c.layer = saved;
}

fn void handle_token(Ctx* c, char[] raw, usz off, bool near)
{
	char[] tok = util::trim_punct(raw);
	usz tl = util::ulen(tok);
	if (tl < 4) return;

	find_tg_token(c, tok, off);

	usz plen = url_prefix(tok);
	if (plen > 0 && tl > plen)
	{
		usz he = plen;
		while (he < tl && tok[he] != '/' && tok[he] != '?') { he++; }
		char[] host = tok[plen:he - plen];
		if (is_noise(host)) return;
		if (util::contains_ci(tok, "/api/webhooks/"))
		{
			add(c, Kind.WEBHOOK, tok, off, 95);
		}
		else
		{
			add(c, Kind.URL, tok, off, 75);
		}
		classify_host(c, host, off + plen, 80);
		return;
	}

	// key=value pairs: classify the value ("c2=panel.example.xyz", "ip=1.2.3.4:4444", "key=<hex>")
	for (usz q = 0; q < tl; q++)
	{
		if (tok[q] == '=' && q + 1 < tl)
		{
			handle_token(c, tok[q + 1:tl - q - 1], off + q + 1, near);
			return;
		}
	}

	if (classify_host(c, tok, off, 0)) return;
	if (check_wallet(c, tok, off, near)) return;

	if ((tl == 32 || tl == 64) && util::is_hex(tok) && util::entropy(tok) > 3.0)
	{
		uint cf = 50;
		if (near) { cf = 85; }
		add(c, Kind.KEY_HEX, tok, off, cf);
		return;
	}

	bool b64_len = tl == 24 || tl == 32 || tl == 43 || tl == 44;
	if (near && b64_len && util::is_b64(tok) && util::entropy(tok) > 3.8)
	{
		add(c, Kind.KEY_B64, tok, off, 70);
		return;
	}

	try_b64_payload(c, tok, off);
}

// version numbers and network addresses that are not real hosts (4.2.0.1, 1.7.3.0, 15.8.0.0, ...)
fn bool looks_like_version(uint[4] o)
{
	if (o[3] == 0) return true;
	if (o[0] < 32 && o[1] < 16 && o[2] < 16 && o[3] < 16) return true;
	if (o[0] < 32 && (o[1] == 0 || o[2] == 0)) return true;
	return false;
}

fn bool is_private(uint[4] o)
{
	if (o[0] == 0 || o[0] == 127 || o[0] >= 224) return true;
	if (o[0] == 10) return true;
	if (o[0] == 192 && o[1] == 168) return true;
	if (o[0] == 172 && o[1] >= 16 && o[1] <= 31) return true;
	if (o[0] == 169 && o[1] == 254) return true;
	return false;
}

fn uint tld_conf(char[] t)
{
	foreach (x : TLDS)
	{
		if (util::eq_ci(t, x)) return 60;
	}
	foreach (x : TLDS_WEAK)
	{
		if (util::eq_ci(t, x)) return 45;
	}
	return 0;
}

fn bool is_noise(char[] d)
{
	foreach (x : NOISE)
	{
		if (util::ends_with_ci(d, x)) return true;
	}
	return false;
}

fn bool is_ddns(char[] d)
{
	foreach (x : DDNS)
	{
		if (util::ends_with_ci(d, x)) return true;
	}
	return false;
}

// plausible hostname shape: letters all one case, and a non-TLD label of 3+ chars
// (rejects random-looking hits like "2.cC", "dl.Me", "55.SU", "MyApplication.app")
fn bool domain_shape_ok(char[] s)
{
	usz n = util::ulen(s);
	bool up = false;
	bool lo = false;
	usz longest = 0;
	usz cur = 0;
	bool[256] seen;
	uint distinct = 0;
	for (usz i = 0; i < n; i++)
	{
		char ch = s[i];
		if (util::is_alnum(ch))
		{
			char lc = util::lower(ch);
			if (!seen[lc])
			{
				seen[lc] = true;
				distinct++;
			}
		}
		if (ch >= 'A' && ch <= 'Z') { up = true; }
		if (ch >= 'a' && ch <= 'z') { lo = true; }
		if (ch == '.')
		{
			if (cur > longest) { longest = cur; }
			cur = 0;
		}
		else
		{
			cur++;
		}
	}
	if (up && lo) return false;
	return longest >= 3 && distinct >= 3;
}

// returns 0 when not a domain, otherwise the base confidence
fn uint domain_conf(char[] s)
{
	usz sl = util::ulen(s);
	if (sl < 4 || sl > 100) return 0;
	bool dot = false;
	usz lstart = 0;
	for (usz i = 0; i < sl; i++)
	{
		char ch = s[i];
		if (ch == '.')
		{
			if (i == lstart) return 0;
			dot = true;
			lstart = i + 1;
		}
		else if (!(util::is_alnum(ch) || ch == '-'))
		{
			return 0;
		}
	}
	if (!dot || lstart >= sl) return 0;
	if (is_noise(s)) return 0;
	if (!domain_shape_ok(s)) return 0;
	uint cf = tld_conf(s[lstart:sl - lstart]);
	if (cf == 0) return 0;
	if (is_ddns(s)) return 85;
	return cf;
}

// host may carry ":port". returns true when recognised as IP or domain
fn bool classify_host(Ctx* c, char[] host_raw, usz off, uint base)
{
	char[] host = host_raw;
	bool has_port = false;
	usz hl = util::ulen(host_raw);
	for (usz i = 0; i < hl; i++)
	{
		if (host_raw[i] == ':')
		{
			char[] port = host_raw[i + 1:hl - i - 1];
			if (port.len == 0 || port.len > 5) return false;
			foreach (pc : port) { if (!util::is_digit(pc)) return false; }
			host = host_raw[:i];
			has_port = true;
			break;
		}
	}

	uint[4] o;
	if (util::parse_ipv4(host, &o))
	{
		if (!c.priv && is_private(o)) return true;
		if (!has_port && base == 0)
		{
			if (looks_like_version(o)) return true;
			if (c.layer == Layer.XOR1) return true;
		}
		uint conf = 55;
		if (has_port) { conf = 75; }
		if (base > 0) { conf = base; }
		add(c, Kind.IPV4, host_raw, off, conf);
		return true;
	}

	uint dc = domain_conf(host);
	if (dc > 0)
	{
		if (base == 0 && c.layer == Layer.XOR1 && util::ulen(host) < 8) return true;
		uint conf = dc;
		if (base > 0 && dc < base) { conf = base; }
		add(c, Kind.DOMAIN, host, off, conf);
		return true;
	}
	return false;
}

fn void add(Ctx* c, Kind kind, char[] text, usz off, uint conf)
{
	if (blocked(off)) return;
	if (c.layer == Layer.XOR1 && in_noxor(off)) return;
	long cnt = (long)c.out.len();
	for (long k = 0; k < cnt; k++)
	{
		Finding e = (*c.out)[k];
		if (e.kind == kind && util::eq_ci_bytes(e.bytes(), text)) return;
	}
	Finding f;
	f.kind = kind;
	f.layer = c.layer;
	f.layer_key = c.lkey;
	f.offset = off;
	f.conf = conf;
	f.set(text);
	c.out.push(f);
}

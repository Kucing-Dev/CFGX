module cfgx::util;
import std::math;

fn usz ulen(char[] s) @inline => (usz)s.len;

fn bool is_print(char c) @inline => c >= 0x20 && c < 0x7f;
fn bool is_digit(char c) @inline => c >= '0' && c <= '9';
fn bool is_alpha(char c) @inline => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
fn bool is_alnum(char c) @inline => is_digit(c) || is_alpha(c);
fn char lower(char c) @inline => (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;

fn bool is_tok(char c) @inline
{
	return is_alnum(c) || c == '.' || c == ':' || c == '/' || c == '_' || c == '-'
		|| c == '@' || c == '%' || c == '?' || c == '=' || c == '&' || c == '+';
}

fn bool is_trim(char c) @inline
{
	return c == '.' || c == ':' || c == '/' || c == '-' || c == '_' || c == '?' || c == '=' || c == '&';
}

fn char[] trim_punct(char[] s)
{
	usz a = 0;
	usz b = ulen(s);
	while (a < b && is_trim(s[a])) { a++; }
	while (b > a && is_trim(s[b - 1])) { b--; }
	return s[a:b - a];
}

fn bool eq_ci(char[] a, String b)
{
	usz n = ulen(a);
	if (n != (usz)b.len) return false;
	for (usz i = 0; i < n; i++)
	{
		if (lower(a[i]) != lower(b[i])) return false;
	}
	return true;
}

fn bool eq_ci_bytes(char[] a, char[] b)
{
	usz n = ulen(a);
	if (n != ulen(b)) return false;
	for (usz i = 0; i < n; i++)
	{
		if (lower(a[i]) != lower(b[i])) return false;
	}
	return true;
}

fn bool contains_ci(char[] hay, String needle)
{
	usz hl = ulen(hay);
	usz nl = (usz)needle.len;
	if (nl == 0 || hl < nl) return false;
	for (usz i = 0; i + nl <= hl; i++)
	{
		bool ok = true;
		for (usz j = 0; j < nl; j++)
		{
			if (lower(hay[i + j]) != lower(needle[j])) { ok = false; break; }
		}
		if (ok) return true;
	}
	return false;
}

fn bool ends_with_ci(char[] s, String suffix)
{
	usz n = ulen(s);
	usz m = (usz)suffix.len;
	if (n < m) return false;
	return eq_ci(s[n - m:m], suffix);
}

fn bool is_hex(char[] s)
{
	if (s.len == 0) return false;
	foreach (c : s)
	{
		bool ok = is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
		if (!ok) return false;
	}
	return true;
}

fn bool is_b64(char[] s)
{
	if (s.len == 0) return false;
	foreach (c : s)
	{
		if (!(is_alnum(c) || c == '+' || c == '/' || c == '=')) return false;
	}
	return true;
}

fn bool parse_ipv4(char[] s, uint[4]* oct)
{
	usz n = ulen(s);
	usz i = 0;
	for (usz k = 0; k < 4; k++)
	{
		if (i >= n || !is_digit(s[i])) return false;
		uint v = 0;
		usz d = 0;
		usz ostart = i;
		while (i < n && is_digit(s[i]))
		{
			v = v * 10 + (uint)(s[i] - '0');
			d++;
			if (d > 3 || v > 255) return false;
			i++;
		}
		if (d > 1 && s[ostart] == '0') return false;
		(*oct)[k] = v;
		if (k < 3)
		{
			if (i >= n || s[i] != '.') return false;
			i++;
		}
	}
	return i == n;
}

fn bool parse_uint(String s, uint* out)
{
	if (s.len == 0) return false;
	uint v = 0;
	foreach (c : s)
	{
		if (!is_digit(c)) return false;
		v = v * 10 + (uint)(c - '0');
	}
	*out = v;
	return true;
}

fn int hexval(char c)
{
	if (c >= '0' && c <= '9') return (int)(c - '0');
	if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
	if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
	return -1;
}

fn double entropy(char[] data)
{
	if (data.len == 0) return 0;
	uint[256] freq;
	foreach (b : data) { freq[b]++; }
	double n = (double)data.len;
	double h = 0;
	foreach (f : freq)
	{
		if (f == 0) continue;
		double p = (double)f / n;
		h -= p * math::log2(p);
	}
	return h;
}

fn void entropy_map(char[] data, double[64]* out)
{
	usz dl = ulen(data);
	usz chunk = dl / 64;
	if (chunk == 0) { chunk = 1; }
	for (usz i = 0; i < 64; i++)
	{
		usz a = i * chunk;
		if (a >= dl) { (*out)[i] = 0; continue; }
		usz len = chunk;
		if (a + len > dl) { len = dl - a; }
		(*out)[i] = entropy(data[a:len]);
	}
}

// number of visible glyphs in a UTF-8 string
fn usz vis_len(String s)
{
	usz n = 0;
	foreach (c : s)
	{
		if ((c & 0xC0) != 0x80) { n++; }
	}
	return n;
}

fn String detect_format(char[] d)
{
	usz n = ulen(d);
	if (n >= 4 && d[0] == 'P' && d[1] == 'K' && d[2] == 3 && d[3] == 4) return "ZIP / APK / JAR";
	if (n >= 4 && d[0] == 0x7f && d[1] == 'E' && d[2] == 'L' && d[3] == 'F') return "ELF";
	if (n >= 2 && d[0] == 'M' && d[1] == 'Z') return "PE (Windows)";
	if (n >= 4 && d[0] == 'd' && d[1] == 'e' && d[2] == 'x' && d[3] == 0x0a) return "Android DEX";
	if (n >= 4 && d[0] == 3 && d[1] == 0 && d[2] == 8 && d[3] == 0) return "Android binary XML";
	return "raw / unknown";
}

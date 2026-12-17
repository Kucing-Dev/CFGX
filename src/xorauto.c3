module cfgx::xorauto;
import cfgx::types, cfgx::util, cfgx::crypto, cfgx::scanner;

// ---------------------------------------------------------------
//  Automatic recovery of REPEATING-key XOR (key length 2..32).
//  Three independent sources of key candidates:
//   1. known plaintext: "This program cannot be run in DOS mode" (XOR-encoded PE)
//   2. known plaintext: "http://" / "https://" (short keys, text configs)
//   3. repeating pattern left behind by zero padding (key shows through)
//  Each candidate is applied to the whole file in place, scanned,
//  restored, and kept only if it yields a confident IOC or a PE.
//  Keys are reported aligned to file offset 0, so they can be reused
//  with --xor-key.
// ---------------------------------------------------------------

const String DOS = "This program cannot be run in DOS mode";

struct Cand
{
	char[32] key;
	uint len;
	uint method;
	usz pos;
	usz blob;
	usz run;
	bool ispe;
	bool keep;
	uint nfind;
}

Cand[12] g_cands;
uint g_ncands;
Cand[64] g_raw;
uint g_nraw;

fn uint min_period(char[] key, uint kl)
{
	for (uint p = 1; p <= kl; p++)
	{
		if (kl % p != 0) continue;
		bool ok = true;
		for (uint i = p; i < kl; i++)
		{
			if (key[i] != key[i - p])
			{
				ok = false;
				break;
			}
		}
		if (ok) return p;
	}
	return kl;
}

fn void add_cand(char[] key, uint kl, uint method, usz pos, usz blob, usz run, bool ispe)
{
	uint p = min_period(key, kl);
	if (p == 1) return;
	for (uint i = 0; i < g_ncands; i++)
	{
		if (g_cands[i].len != p) continue;
		bool same = true;
		for (uint j = 0; j < p; j++)
		{
			if (g_cands[i].key[j] != key[j])
			{
				same = false;
				break;
			}
		}
		if (same)
		{
			if (ispe && !g_cands[i].ispe)
			{
				g_cands[i].ispe = true;
				g_cands[i].blob = blob;
				g_cands[i].method = method;
			}
			return;
		}
	}
	if (g_ncands >= 12) return;
	Cand* c = &g_cands[g_ncands];
	for (uint j = 0; j < p; j++) { c.key[j] = key[j]; }
	c.len = p;
	c.method = method;
	c.pos = pos;
	c.blob = blob;
	c.run = run;
	c.ispe = ispe;
	c.keep = false;
	c.nfind = 0;
	g_ncands++;
}

// ---- source 1: DOS stub known plaintext ----
fn void find_dos(char[] d)
{
	usz n = (usz)d.len;
	usz m = (usz)DOS.len;
	if (n < m + 0x4E + 2) return;
	for (usz p = 0x4E; p + m <= n; p++)
	{
		for (uint kl = 2; kl <= 24; kl++)
		{
			usz ul = (usz)kl;
			bool ok = true;
			for (usz i = ul; i < m; i++)
			{
				if ((d[p + i] ^ DOS[i]) != (d[p + i - ul] ^ DOS[i - ul]))
				{
					ok = false;
					break;
				}
			}
			if (!ok) continue;

			char[32] key;
			for (usz t = 0; t < ul; t++) { key[(p + t) % ul] = d[p + t] ^ DOS[t]; }
			usz b = p - 0x4E;
			char c0 = d[b] ^ key[b % ul];
			char c1 = d[b + 1] ^ key[(b + 1) % ul];
			if (c0 == 'M' && c1 == 'Z') { add_cand(key[:kl], kl, 2, p, b, 0, true); }
			break;
		}
	}
}

// ---- source 2: http:// and https:// known plaintext (short keys only) ----
fn void find_crib(char[] d, String crib, uint maxl)
{
	usz n = (usz)d.len;
	usz m = (usz)crib.len;
	if (n < m + 49) return;
	for (usz p = 0; p + m + 48 <= n; p++)
	{
		for (uint kl = 2; kl <= maxl; kl++)
		{
			usz ul = (usz)kl;
			bool ok = true;
			for (usz i = ul; i < m; i++)
			{
				if ((d[p + i] ^ crib[i]) != (d[p + i - ul] ^ crib[i - ul]))
				{
					ok = false;
					break;
				}
			}
			if (!ok) continue;

			char[32] key;
			for (usz t = 0; t < ul; t++) { key[(p + t) % ul] = d[p + t] ^ crib[t]; }
			// the 48 bytes after the crib must decode to mostly printable text
			usz printable = 0;
			uint distinct = 0;
			bool[256] seen;
			for (usz j = 0; j < 48; j++)
			{
				char dc = d[p + m + j] ^ key[(p + m + j) % ul];
				if (util::is_print(dc)) { printable++; }
				if (!seen[dc])
				{
					seen[dc] = true;
					distinct++;
				}
			}
			if (printable * 100 >= 48 * 90 && distinct >= 4) { add_cand(key[:kl], kl, 3, p, 0, 0, false); }
			break;
		}
	}
}

// ---- source 3: repeating pattern (zero padding XORed with the key) ----
fn void raw_run(char[] d, uint kl, usz start, usz run)
{
	usz ul = (usz)kl;
	char[32] key;
	bool[256] seen;
	uint distinct = 0;
	uint zeros = 0;
	bool allzero = true;
	bool boring = true;
	for (usz t = 0; t < ul; t++)
	{
		char bv = d[start + t];
		key[(start + t) % ul] = bv;
		if (!seen[bv])
		{
			seen[bv] = true;
			distinct++;
		}
		if (bv == 0)
		{
			zeros++;
		}
		else
		{
			allzero = false;
		}
		if (bv != 0 && bv != 0xFF && bv != 0xCC && bv != 0x90) { boring = false; }
	}
	if (distinct < 2 || allzero || boring) return;
	if (zeros * 4 > kl) return;
	if (min_period(key[:kl], kl) < kl) return;

	for (uint i = 0; i < g_nraw; i++)
	{
		if (g_raw[i].len != kl) continue;
		bool same = true;
		for (uint j = 0; j < kl; j++)
		{
			if (g_raw[i].key[j] != key[j])
			{
				same = false;
				break;
			}
		}
		if (same)
		{
			if (run > g_raw[i].run) { g_raw[i].run = run; }
			return;
		}
	}
	uint slot = g_nraw;
	if (g_nraw >= 64)
	{
		slot = 0;
		for (uint i = 1; i < 64; i++)
		{
			if (g_raw[i].run < g_raw[slot].run) { slot = i; }
		}
		if (g_raw[slot].run >= run) return;
	}
	else
	{
		g_nraw++;
	}
	for (uint j = 0; j < kl; j++) { g_raw[slot].key[j] = key[j]; }
	g_raw[slot].len = kl;
	g_raw[slot].pos = start;
	g_raw[slot].run = run;
}

fn void find_runs(char[] d)
{
	usz n = (usz)d.len;
	for (uint kl = 2; kl <= 32; kl++)
	{
		usz ul = (usz)kl;
		usz ml = ul * 4;
		if (ml < 64) { ml = 64; }
		usz run = 0;
		usz i = 0;
		while (i + ul < n)
		{
			if (d[i] == d[i + ul])
			{
				run++;
			}
			else
			{
				if (run >= ml) { raw_run(d, kl, i - run, run); }
				run = 0;
			}
			i++;
		}
		if (run >= ml) { raw_run(d, kl, i - run, run); }
	}
	// strongest runs first
	for (uint a = 0; a < g_nraw; a++)
	{
		uint best = a;
		for (uint b = a + 1; b < g_nraw; b++)
		{
			if (g_raw[b].run > g_raw[best].run) { best = b; }
		}
		if (best != a)
		{
			Cand tmpc = g_raw[a];
			g_raw[a] = g_raw[best];
			g_raw[best] = tmpc;
		}
		add_cand(g_raw[a].key[:g_raw[a].len], g_raw[a].len, 1, g_raw[a].pos, 0, g_raw[a].run, false);
	}
}

// ---- driver: try every candidate on the whole file (in place, restored afterwards) ----
fn void run(char[] d, FindingList* out, bool priv)
{
	g_ncands = 0;
	g_nraw = 0;
	find_dos(d);
	find_crib(d, "http://", 4);
	find_crib(d, "https://", 5);
	find_runs(d);

	FindingList tmp;
	defer tmp.free();
	for (uint i = 0; i < g_ncands; i++)
	{
		Cand* c = &g_cands[i];
		crypto::xork(d, c.key[:c.len]);
		tmp.clear();
		scanner::scan(d, Layer.XORK, i + 1, &tmp, priv, false);
		uint best = 0;
		uint good = 0;
		long total = (long)tmp.len();
		for (long k = 0; k < total; k++)
		{
			Finding f = tmp[k];
			if (f.conf > best) { best = f.conf; }
			if (f.conf >= 50) { good++; }
		}
		if (best >= 75 || c.ispe)
		{
			scanner::scan(d, Layer.XORK, i + 1, out, priv, true);
			c.keep = true;
			c.nfind = good;
		}
		crypto::xork(d, c.key[:c.len]);
	}
}

// ---- accessors for the report ----
fn uint kept_count()
{
	uint n = 0;
	for (uint i = 0; i < g_ncands; i++)
	{
		if (g_cands[i].keep) { n++; }
	}
	return n;
}

fn String method_label(uint m)
{
	if (m == 1) return "zero-padding pattern";
	if (m == 2) return "DOS-stub known plaintext";
	return "http:// known plaintext";
}

fn uint risk_points()
{
	uint s = 0;
	for (uint i = 0; i < g_ncands; i++)
	{
		if (!g_cands[i].keep) continue;
		if (g_cands[i].ispe) return 12;
		s = 6;
	}
	return s;
}

module cfgx::dotnet;
import cfgx::types, cfgx::util, cfgx::pe, cfgx::scanner;

// ---------------------------------------------------------------
//  .NET metadata parser (ECMA-335): CLR header, metadata streams,
//  #US user strings, #Strings heap, ManifestResource table and the
//  managed resource blob. Read-only and bounds-checked.
//  User strings and resources are fed to the IOC scanner with
//  their own layers (net-us / net-res), so findings say where they
//  came from.
// ---------------------------------------------------------------

struct NetStream
{
	char[16] name;
	usz nlen;
}

struct Notable
{
	char[64] text;
	usz tlen;
	usz off;
}

struct NetRes
{
	char[48] name;
	usz nlen;
	usz foff;
	uint size;
	double ent;
	uint kind;
	bool embedded;
}

struct ObfName
{
	String needle;
	String label;
}

const ObfName[*] OBFS = {
	{ "ConfusedByAttribute", "ConfuserEx" },
	{ "ConfuserEx", "ConfuserEx" },
	{ "SmartAssembly", "SmartAssembly" },
	{ "DotfuscatorAttribute", "Dotfuscator" },
	{ "Eazfuscator", "Eazfuscator.NET" },
	{ "ObfuscatedByAgileDotNet", "Agile.NET (CliSecure)" },
	{ "AgileDotNetRT", "Agile.NET (CliSecure)" },
	{ "BabelObfuscatorAttribute", "Babel Obfuscator" },
	{ "CryptoObfuscator", "Crypto Obfuscator" },
	{ "DeepSeaObfuscator", "DeepSea Obfuscator" },
	{ "Xenocode", "Xenocode" },
};

bool g_net;
bool g_few_strings;
uint g_cor_flags;
uint g_cor_major;
uint g_cor_minor;
char[32] g_ver;
usz g_vlen;
NetStream[8] g_streams;
uint g_nstreams;
usz g_str_off;
uint g_str_size;
usz g_us_off;
uint g_us_size;
usz g_blob_off;
uint g_blob_size;
usz g_tab_off;
usz g_tab_data;
usz g_cres_off;
uint g_cres_size;
uint[64] g_rows;
uint g_sstr;
uint g_sguid;
uint g_sblob;
uint g_types;
uint g_methods;
char[48] g_asm;
usz g_asmlen;
uint g_us_count;
uint g_us_b64;
uint g_us_bin;
Notable[8] g_notable;
uint g_nnotable;
String[8] g_obf;
uint g_nobf;
NetRes[24] g_nres;
uint g_nnres;
uint g_nres_total;

// ---- metadata table layout helpers (ECMA-335 II.22) ----
fn uint rr(uint t)
{
	if (t >= 64) return 0;
	return g_rows[t];
}

fn uint mx(uint a, uint b)
{
	if (a > b) return a;
	return b;
}

fn uint csz(uint bits, uint maxrows)
{
	uint lim = (uint)1 << (16 - bits);
	if (maxrows < lim) return 2;
	return 4;
}

fn uint ix(uint t)
{
	if (rr(t) < 65536) return 2;
	return 4;
}

fn uint c_tdor() => csz(2, mx(mx(rr(2), rr(1)), rr(0x1B)));
fn uint c_hc() => csz(2, mx(mx(rr(4), rr(8)), rr(0x17)));
fn uint c_hfm() => csz(1, mx(rr(4), rr(8)));
fn uint c_hds() => csz(2, mx(mx(rr(2), rr(6)), rr(0x20)));
fn uint c_mrp() => csz(3, mx(mx(mx(rr(2), rr(1)), mx(rr(0x1A), rr(6))), rr(0x1B)));
fn uint c_hs() => csz(1, mx(rr(0x14), rr(0x17)));
fn uint c_mdor() => csz(1, mx(rr(6), rr(0xA)));
fn uint c_mf() => csz(1, mx(rr(4), rr(6)));
fn uint c_impl() => csz(2, mx(mx(rr(0x26), rr(0x23)), rr(0x27)));
fn uint c_cat() => csz(3, mx(rr(6), rr(0xA)));
fn uint c_rs() => csz(2, mx(mx(rr(0), rr(0x1A)), mx(rr(0x23), rr(1))));

fn uint c_hca()
{
	uint[22] t = { 6, 4, 1, 2, 8, 9, 0xA, 0, 0xE, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B };
	uint m = 0;
	for (usz i = 0; i < 22; i++) { m = mx(m, rr(t[i])); }
	return csz(5, m);
}

fn uint row_size(uint t)
{
	uint s = g_sstr;
	uint g = g_sguid;
	uint b = g_sblob;
	if (t == 0x00) return 2 + s + g + g + g;
	if (t == 0x01) return c_rs() + s + s;
	if (t == 0x02) return 4 + s + s + c_tdor() + ix(4) + ix(6);
	if (t == 0x03) return ix(4);
	if (t == 0x04) return 2 + s + b;
	if (t == 0x05) return ix(6);
	if (t == 0x06) return 4 + 2 + 2 + s + b + ix(8);
	if (t == 0x07) return ix(8);
	if (t == 0x08) return 2 + 2 + s;
	if (t == 0x09) return ix(2) + c_tdor();
	if (t == 0x0A) return c_mrp() + s + b;
	if (t == 0x0B) return 2 + c_hc() + b;
	if (t == 0x0C) return c_hca() + c_cat() + b;
	if (t == 0x0D) return c_hfm() + b;
	if (t == 0x0E) return 2 + c_hds() + b;
	if (t == 0x0F) return 2 + 4 + ix(2);
	if (t == 0x10) return 4 + ix(4);
	if (t == 0x11) return b;
	if (t == 0x12) return ix(2) + ix(0x14);
	if (t == 0x13) return ix(0x14);
	if (t == 0x14) return 2 + s + c_tdor();
	if (t == 0x15) return ix(2) + ix(0x17);
	if (t == 0x16) return ix(0x17);
	if (t == 0x17) return 2 + s + b;
	if (t == 0x18) return 2 + ix(6) + c_hs();
	if (t == 0x19) return ix(2) + c_mdor() + c_mdor();
	if (t == 0x1A) return s;
	if (t == 0x1B) return b;
	if (t == 0x1C) return 2 + c_mf() + s + ix(0x1A);
	if (t == 0x1D) return 4 + ix(4);
	if (t == 0x1E) return 8;
	if (t == 0x1F) return 4;
	if (t == 0x20) return 4 + 2 + 2 + 2 + 2 + 4 + b + s + s;
	if (t == 0x21) return 4;
	if (t == 0x22) return 12;
	if (t == 0x23) return 2 + 2 + 2 + 2 + 4 + b + s + s + b;
	if (t == 0x24) return 4 + ix(0x23);
	if (t == 0x25) return 12 + ix(0x23);
	if (t == 0x26) return 4 + s + b;
	if (t == 0x27) return 4 + 4 + s + s + c_impl();
	if (t == 0x28) return 4 + 4 + s + c_impl();
	return 0;
}

fn usz table_off(uint t)
{
	usz off = g_tab_data;
	for (uint k = 0; k < t; k++)
	{
		off += (usz)g_rows[k] * (usz)row_size(k);
	}
	return off;
}

fn uint rdn(char[] d, usz off, uint size)
{
	if (size == 2) return pe::rd16(d, off);
	return pe::rd32(d, off);
}

// copy a NUL-terminated name from the #Strings heap into dst
fn usz read_name(char[] d, uint idx, char[] dst)
{
	usz n = (usz)d.len;
	usz cap = (usz)dst.len;
	if (g_str_off == 0 || (usz)idx >= (usz)g_str_size) return 0;
	usz p = g_str_off + (usz)idx;
	usz k = 0;
	while (k < cap && p + k < n && d[p + k] != 0 && util::is_print(d[p + k]))
	{
		dst[k] = d[p + k];
		k++;
	}
	return k;
}

fn void add_obf(String s)
{
	for (uint i = 0; i < g_nobf; i++)
	{
		if (g_obf[i] == s) return;
	}
	if (g_nobf < 8)
	{
		g_obf[g_nobf] = s;
		g_nobf++;
	}
}

// ---- parse: CLR header, streams, tables, resources ----
fn bool parse(char[] d)
{
	g_net = false;
	if (!pe::g_valid || !pe::g_dotnet) return false;
	usz n = (usz)d.len;
	usz co = pe::rva_to_off(d, pe::dd_rva(d, 14));
	if (co == pe::BAD || co + 72 > n) return false;

	g_cor_major = pe::rd16(d, co + 4);
	g_cor_minor = pe::rd16(d, co + 6);
	uint md_rva = pe::rd32(d, co + 8);
	g_cor_flags = pe::rd32(d, co + 16);
	uint res_rva = pe::rd32(d, co + 24);
	g_cres_size = pe::rd32(d, co + 28);
	g_cres_off = pe::BAD;
	if (res_rva != 0) { g_cres_off = pe::rva_to_off(d, res_rva); }

	usz mo = pe::rva_to_off(d, md_rva);
	if (mo == pe::BAD || mo + 20 > n) return false;
	if (pe::rd32(d, mo) != 0x424A5342) return false;

	uint vlen = pe::rd32(d, mo + 12);
	if (vlen > 255) return false;
	usz vk = 0;
	while (vk < 31 && vk < (usz)vlen && mo + 16 + vk < n && d[mo + 16 + vk] != 0 && util::is_print(d[mo + 16 + vk]))
	{
		g_ver[vk] = d[mo + 16 + vk];
		vk++;
	}
	g_vlen = vk;

	usz sh = mo + 16 + (usz)vlen;
	uint nst = pe::rd16(d, sh + 2);
	if (nst > 8) { nst = 8; }
	usz hp = sh + 4;
	g_nstreams = 0;
	for (uint i = 0; i < nst; i++)
	{
		if (hp + 8 >= n) break;
		uint soff = pe::rd32(d, hp);
		uint ssize = pe::rd32(d, hp + 4);
		usz q = hp + 8;
		usz full = 0;
		while (q + full < n && d[q + full] != 0 && full < 32) { full++; }
		usz k = 0;
		while (k < 15 && k < full)
		{
			g_streams[i].name[k] = d[q + k];
			k++;
		}
		g_streams[i].nlen = k;
		g_nstreams++;
		hp = hp + 8 + (((full + 1) + 3) / 4) * 4;

		usz so = mo + (usz)soff;
		if (so + (usz)ssize > n) continue;
		char[] nm = g_streams[i].name[:k];
		if (util::eq_ci(nm, "#Strings"))
		{
			g_str_off = so;
			g_str_size = ssize;
		}
		else if (util::eq_ci(nm, "#US"))
		{
			g_us_off = so;
			g_us_size = ssize;
		}
		else if (util::eq_ci(nm, "#Blob"))
		{
			g_blob_off = so;
			g_blob_size = ssize;
		}
		else if (util::eq_ci(nm, "#~") || util::eq_ci(nm, "#-"))
		{
			g_tab_off = so;
		}
	}
	g_net = true;

	// obfuscator names live in the #Strings heap (type names)
	if (g_str_off != 0 && g_str_off + (usz)g_str_size <= n)
	{
		char[] heap = d[g_str_off:(usz)g_str_size];
		usz no = (usz)OBFS.len;
		for (usz i = 0; i < no; i++)
		{
			if (util::contains_ci(heap, OBFS[i].needle)) { add_obf(OBFS[i].label); }
		}
	}

	// ---- #~ tables ----
	if (g_tab_off == 0 || g_tab_off + 24 > n) return true;
	usz t0 = g_tab_off;
	uint heaps = (uint)d[t0 + 6];
	g_sstr = 2;
	g_sguid = 2;
	g_sblob = 2;
	if ((heaps & 1) != 0) { g_sstr = 4; }
	if ((heaps & 2) != 0) { g_sguid = 4; }
	if ((heaps & 4) != 0) { g_sblob = 4; }
	uint vlo = pe::rd32(d, t0 + 8);
	uint vhi = pe::rd32(d, t0 + 12);
	usz rp = t0 + 24;
	for (uint t = 0; t < 64; t++)
	{
		bool isset = false;
		if (t < 32)
		{
			isset = ((vlo >> t) & 1) != 0;
		}
		else
		{
			isset = ((vhi >> (t - 32)) & 1) != 0;
		}
		if (isset)
		{
			g_rows[t] = pe::rd32(d, rp);
			rp += 4;
		}
	}
	if ((heaps & 0x40) != 0) { rp += 4; }
	g_tab_data = rp;
	g_types = rr(2);
	g_methods = rr(6);

	// assembly name
	if (rr(0x20) > 0)
	{
		usz ao = table_off(0x20);
		if (ao + 16 + (usz)g_sblob + 4 < n)
		{
			uint nidx = rdn(d, ao + 16 + (usz)g_sblob, g_sstr);
			g_asmlen = read_name(d, nidx, g_asm[:47]);
		}
	}

	// managed resources (ManifestResource table, id 0x28)
	uint rcount = rr(0x28);
	usz rowsz = (usz)row_size(0x28);
	usz mro = table_off(0x28);
	for (uint r = 0; r < rcount; r++)
	{
		usz ro = mro + (usz)r * rowsz;
		if (ro + rowsz > n) break;
		g_nres_total++;
		uint roff = pe::rd32(d, ro);
		uint nidx = rdn(d, ro + 8, g_sstr);
		uint implidx = rdn(d, ro + 8 + (usz)g_sstr, c_impl());
		if (g_nnres >= 24) continue;

		NetRes* nr = &g_nres[g_nnres];
		nr.nlen = read_name(d, nidx, nr.name[:47]);
		nr.foff = pe::BAD;
		nr.size = 0;
		nr.ent = 0;
		nr.kind = 0;
		nr.embedded = false;
		if (implidx == 0 && g_cres_off != pe::BAD)
		{
			usz ho = g_cres_off + (usz)roff;
			uint rsize = pe::rd32(d, ho);
			usz fo = ho + 4;
			if (fo + (usz)rsize <= n)
			{
				nr.foff = fo;
				nr.size = rsize;
				nr.embedded = true;
				nr.kind = pe::classify(d, fo, (usz)rsize);
				if (nr.kind == 0 && (usz)rsize >= 4 && pe::rd32(d, fo) == 0xBEEFCACE) { nr.kind = 4; }
				if (nr.nlen >= 8 && util::eq_ci(nr.name[:8], "costura.")) { nr.kind = 5; }
				usz es = (usz)rsize;
				if (es > 1048576) { es = 1048576; }
				if (es > 0) { nr.ent = util::entropy(d[fo:es]); }
			}
		}
		g_nnres++;
	}
	return true;
}

fn void note(char[] s, usz off)
{
	if (g_nnotable >= 8) return;
	Notable* nt = &g_notable[g_nnotable];
	usz n = (usz)s.len;
	if (n > 63) { n = 63; }
	for (usz k = 0; k < n; k++) { nt.text[k] = s[k]; }
	nt.tlen = n;
	nt.off = off;
	g_nnotable++;
}

// "ABCDEFGHIJ..." style alphabets look like base64 but are not
fn bool sequential(char[] s)
{
	usz n = (usz)s.len;
	usz run = 0;
	usz best = 0;
	for (usz i = 1; i < n; i++)
	{
		if ((uint)s[i] == (uint)s[i - 1] + 1)
		{
			run++;
			if (run > best) { best = run; }
		}
		else
		{
			run = 0;
		}
	}
	return best >= 8;
}

// ---- scan: #US user strings + managed resources go through the IOC scanner ----
// .NET filter: code/metadata sections are noise for IOCs. Only the #US heap and
// the managed resources count (everything else in executable sections is skipped).
fn void register_filters()
{
	usz ns = (usz)pe::g_nsecs;
	for (usz i = 0; i < ns; i++)
	{
		if ((pe::g_secs[i].chars & 0x20000000) != 0)
		{
			usz a = (usz)pe::g_secs[i].raddr;
			scanner::skip_range(a, a + (usz)pe::g_secs[i].rsize);
		}
	}
	if (g_us_off != 0)
	{
		scanner::allow_range(g_us_off, g_us_off + (usz)g_us_size);
		scanner::noxor_range(g_us_off, g_us_off + (usz)g_us_size);
	}
	for (uint i = 0; i < g_nnres; i++)
	{
		if (g_nres[i].embedded && g_nres[i].foff != pe::BAD && g_nres[i].kind != 5)
		{
			scanner::allow_range(g_nres[i].foff, g_nres[i].foff + (usz)g_nres[i].size);
		}
	}
}

fn void scan(char[] d, FindingList* out, bool priv)
{
	if (!g_net) return;
	register_filters();
	usz n = (usz)d.len;
	g_us_count = 0;
	g_us_b64 = 0;
	g_us_bin = 0;
	g_nnotable = 0;

	scanner::Ctx c;
	c.layer = Layer.NETUS;
	c.lkey = 0;
	c.out = out;
	c.priv = priv;
	c.feed = true;
	char[512] buf;

	usz end = g_us_off + (usz)g_us_size;
	if (g_us_off != 0 && end <= n)
	{
		usz p = g_us_off + 1;
		while (p < end)
		{
			uint b0 = (uint)d[p];
			usz len = 0;
			usz hdr = 0;
			if ((b0 & 0x80) == 0)
			{
				len = (usz)b0;
				hdr = 1;
			}
			else if ((b0 & 0xC0) == 0x80)
			{
				if (p + 1 >= end) break;
				len = (usz)(((b0 & 0x3F) << 8) | (uint)d[p + 1]);
				hdr = 2;
			}
			else if ((b0 & 0xE0) == 0xC0)
			{
				if (p + 3 >= end) break;
				len = (usz)(((b0 & 0x1F) << 24) | ((uint)d[p + 1] << 16) | ((uint)d[p + 2] << 8) | (uint)d[p + 3]);
				hdr = 4;
			}
			else
			{
				break;
			}
			if (len == 0)
			{
				p += hdr;
				continue;
			}
			usz sp = p + hdr;
			if (sp + len > end) break;

			usz nch = (len - 1) / 2;
			g_us_count++;
			if (nch > 500) { nch = 500; }
			usz good = 0;
			for (usz k = 0; k < nch; k++)
			{
				char lo = d[sp + k * 2];
				char hi = d[sp + k * 2 + 1];
				if (hi == 0 && util::is_print(lo))
				{
					buf[k] = lo;
					good++;
				}
				else
				{
					buf[k] = '?';
				}
			}
			if (nch >= 4)
			{
				if (good * 100 >= nch * 90)
				{
					scanner::handle_run(&c, buf[:nch], sp);
				}
				else
				{
					g_us_bin++;
				}
			}
			if (nch >= 20 && good == nch && util::is_b64(buf[:nch]) && !sequential(buf[:nch]))
			{
				g_us_b64++;
				note(buf[:nch], sp);
			}
			p = sp + len;
		}
	}

	// managed resources, scanned on their own so findings are attributed to them
	for (uint i = 0; i < g_nnres; i++)
	{
		if (!g_nres[i].embedded || g_nres[i].foff == pe::BAD || g_nres[i].size == 0 || g_nres[i].kind == 5) continue;
		usz sz2 = (usz)g_nres[i].size;
		if (sz2 > 8388608) { sz2 = 8388608; }
		scanner::scan_at(d[g_nres[i].foff:sz2], g_nres[i].foff, Layer.NETRES, 0, out, priv, true);
	}

	g_few_strings = g_methods >= 20 && g_us_count <= 3;
}

// ---- labels / accessors for the report ----
fn String ver() => (String)g_ver[:g_vlen];
fn String asm_name() => (String)g_asm[:g_asmlen];
fn String stream_name(usz i) => (String)g_streams[i].name[:g_streams[i].nlen];
fn String res_name(usz i) => (String)g_nres[i].name[:g_nres[i].nlen];
fn String notable_text(usz i) => (String)g_notable[i].text[:g_notable[i].tlen];

fn String kind_label(uint k)
{
	if (k == 1) return "embedded PE";
	if (k == 2) return "embedded ZIP";
	if (k == 3) return "embedded ELF";
	if (k == 4) return ".resources file";
	if (k == 5) return "Costura embedded dependency";
	return "";
}

// where a file offset falls inside the .NET metadata (for annotating findings)
fn String region_of(usz off)
{
	if (!g_net) return "";
	for (uint i = 0; i < g_nnres; i++)
	{
		if (!g_nres[i].embedded || g_nres[i].foff == pe::BAD) continue;
		if (off >= g_nres[i].foff && off < g_nres[i].foff + (usz)g_nres[i].size) return res_name(i);
	}
	if (g_us_off != 0 && off >= g_us_off && off < g_us_off + (usz)g_us_size) return "#US heap";
	if (g_str_off != 0 && off >= g_str_off && off < g_str_off + (usz)g_str_size) return "#Strings heap";
	if (g_blob_off != 0 && off >= g_blob_off && off < g_blob_off + (usz)g_blob_size) return "#Blob heap";
	return "";
}

fn uint risk_points()
{
	if (!g_net) return 0;
	uint s = 0;
	if (g_nobf > 0) { s += 5; }
	if (g_few_strings) { s += 3; }
	for (uint i = 0; i < g_nnres; i++)
	{
		if (g_nres[i].kind >= 1 && g_nres[i].kind <= 3)
		{
			s += 8;
			break;
		}
	}
	for (uint i = 0; i < g_nnres; i++)
	{
		if (g_nres[i].ent >= 7.2 && g_nres[i].size >= 1024 && g_nres[i].kind != 5)
		{
			s += 6;
			break;
		}
	}
	return s;
}

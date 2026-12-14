module cfgx::pe;
import cfgx::util;

// ---------------------------------------------------------------
//  PE (EXE / DLL) parser: headers, sections + entropy, imports,
//  resources, overlay, packing indicators, capabilities.
//  Read-only, bounds-checked, never executes anything.
// ---------------------------------------------------------------

const usz BAD = 0xFFFFFFFFFFFF;

struct Section
{
	char[9] name;
	usz nlen;
	uint vsize;
	uint vaddr;
	uint rsize;
	uint raddr;
	uint chars;
	double ent;
}

struct ImpDll
{
	char[48] name;
	usz nlen;
	uint count;
}

struct Res
{
	uint type;
	uint id;
	uint size;
	usz foff;
	double ent;
	uint kind;
}

struct CapApi
{
	uint cap;
	String api;
}

struct PackName
{
	String name;
	String label;
}

const String[*] CAP_NAMES = {
	"Network communication",
	"Process injection",
	"Runtime API resolution",
	"Registry persistence",
	"Cryptography / DPAPI",
	"Anti-debugging",
	"Input capture / keylogging",
};

const uint[*] CAP_NEED = { 1, 2, 2, 2, 1, 1, 1 };

const CapApi[*] CAPAPIS = {
	{ 0, "InternetOpen" }, { 0, "InternetConnect" }, { 0, "InternetOpenUrl" }, { 0, "HttpOpenRequest" },
	{ 0, "HttpSendRequest" }, { 0, "InternetReadFile" }, { 0, "URLDownloadToFile" }, { 0, "WinHttpOpen" },
	{ 0, "WinHttpConnect" }, { 0, "WSAStartup" }, { 0, "getaddrinfo" }, { 0, "gethostbyname" }, { 0, "connect" },
	{ 1, "VirtualAllocEx" }, { 1, "WriteProcessMemory" }, { 1, "CreateRemoteThread" }, { 1, "NtUnmapViewOfSection" },
	{ 1, "SetThreadContext" }, { 1, "QueueUserAPC" }, { 1, "NtWriteVirtualMemory" },
	{ 2, "LoadLibrary" }, { 2, "LoadLibraryEx" }, { 2, "GetProcAddress" },
	{ 3, "RegSetValueEx" }, { 3, "RegCreateKeyEx" }, { 3, "RegOpenKeyEx" }, { 3, "RegSetKeyValue" },
	{ 4, "CryptDecrypt" }, { 4, "CryptEncrypt" }, { 4, "CryptAcquireContext" }, { 4, "CryptCreateHash" },
	{ 4, "CryptDeriveKey" }, { 4, "CryptUnprotectData" }, { 4, "BCryptDecrypt" }, { 4, "BCryptEncrypt" },
	{ 5, "IsDebuggerPresent" }, { 5, "CheckRemoteDebuggerPresent" }, { 5, "NtQueryInformationProcess" }, { 5, "OutputDebugString" },
	{ 6, "SetWindowsHookEx" }, { 6, "GetAsyncKeyState" }, { 6, "GetKeyboardState" }, { 6, "GetClipboardData" },
};

const PackName[*] PACKS = {
	{ "UPX0", "UPX packer section" }, { "UPX1", "UPX packer section" }, { "UPX2", "UPX packer section" },
	{ ".aspack", "ASPack section" }, { ".adata", "ASPack section" },
	{ ".vmp0", "VMProtect section" }, { ".vmp1", "VMProtect section" },
	{ ".themida", "Themida section" }, { ".petite", "Petite packer section" },
	{ ".nsp0", "NsPack section" }, { ".nsp1", "NsPack section" },
	{ ".mpress1", "MPRESS section" }, { ".mpress2", "MPRESS section" },
	{ ".enigma1", "Enigma Protector section" }, { ".enigma2", "Enigma Protector section" },
};

// ---- parse results (globals, filled by parse()) ----
bool g_valid;
bool g_is64;
bool g_dll;
bool g_dotnet;
uint g_machine;
uint g_timestamp;
uint g_chars;
uint g_entry;
uint g_subsystem;
uint g_nsecs;
Section[24] g_secs;
usz g_headers_end;
usz g_overlay_off;
usz g_overlay_size;
double g_overlay_ent;
uint g_overlay_kind;
usz g_cert_off;
uint g_cert_size;
uint g_ndlls;
uint g_nfuncs;
ImpDll[32] g_dlls;
bool g_dll_net;
bool[64] g_chit;
bool g_rsrc;
uint g_nres;
uint g_res_total;
Res[48] g_res;
String[16] g_pack;
uint g_npack;
usz g_dd;
uint g_ndd;

// ---- bounds-checked readers ----
fn uint rd16(char[] d, usz off)
{
	if (off + 2 > (usz)d.len) return 0;
	return (uint)d[off] | ((uint)d[off + 1] << 8);
}

fn uint rd32(char[] d, usz off)
{
	if (off + 4 > (usz)d.len) return 0;
	return (uint)d[off] | ((uint)d[off + 1] << 8) | ((uint)d[off + 2] << 16) | ((uint)d[off + 3] << 24);
}

fn uint dd_rva(char[] d, uint idx)
{
	if (idx >= g_ndd) return 0;
	return rd32(d, g_dd + (usz)idx * 8);
}

fn uint dd_size(char[] d, uint idx)
{
	if (idx >= g_ndd) return 0;
	return rd32(d, g_dd + (usz)idx * 8 + 4);
}

fn usz rva_to_off(char[] d, uint rva)
{
	usz n = (usz)d.len;
	usz ns = (usz)g_nsecs;
	for (usz i = 0; i < ns; i++)
	{
		uint span = g_secs[i].vsize;
		if (g_secs[i].rsize > span) { span = g_secs[i].rsize; }
		if (rva >= g_secs[i].vaddr && rva < g_secs[i].vaddr + span)
		{
			usz off = (usz)(rva - g_secs[i].vaddr) + (usz)g_secs[i].raddr;
			if (off < n) return off;
			return BAD;
		}
	}
	if (ns > 0 && (usz)rva < (usz)g_secs[0].vaddr && (usz)rva < n) return (usz)rva;
	return BAD;
}

// 0 none, 1 PE, 2 ZIP, 3 ELF
fn uint classify(char[] d, usz off, usz size)
{
	usz n = (usz)d.len;
	if (size < 4 || off + 4 > n) return 0;
	if (d[off] == 'M' && d[off + 1] == 'Z') return 1;
	if (d[off] == 'P' && d[off + 1] == 'K' && d[off + 2] == 3 && d[off + 3] == 4) return 2;
	if (d[off] == 0x7f && d[off + 1] == 'E' && d[off + 2] == 'L' && d[off + 3] == 'F') return 3;
	return 0;
}

fn String kind_label(uint k)
{
	if (k == 1) return "embedded PE";
	if (k == 2) return "embedded ZIP";
	if (k == 3) return "embedded ELF";
	return "";
}

// ---- imports ----
fn bool api_match(char[] nm, String needle)
{
	usz nl = (usz)needle.len;
	usz ml = (usz)nm.len;
	if (ml < nl || ml > nl + 1) return false;
	for (usz i = 0; i < nl; i++)
	{
		if (nm[i] != needle[i]) return false;
	}
	if (ml == nl) return true;
	char last = nm[nl];
	return last == 'A' || last == 'W';
}

fn void note_api(char[] nm)
{
	usz rows = (usz)CAPAPIS.len;
	for (usz r = 0; r < rows; r++)
	{
		if (api_match(nm, CAPAPIS[r].api)) { g_chit[r] = true; }
	}
}

fn void parse_imports(char[] d)
{
	uint irva = dd_rva(d, 1);
	if (irva == 0) return;
	usz io = rva_to_off(d, irva);
	if (io == BAD) return;
	usz n = (usz)d.len;
	usz step = 4;
	if (g_is64) { step = 8; }

	for (usz i = 0; i < 64; i++)
	{
		usz de = io + i * 20;
		if (de + 20 > n) break;
		uint oft = rd32(d, de);
		uint name_rva = rd32(d, de + 12);
		uint ft = rd32(d, de + 16);
		if (oft == 0 && name_rva == 0 && ft == 0) break;

		ImpDll* dl = null;
		usz no = rva_to_off(d, name_rva);
		if (no != BAD && g_ndlls < 32)
		{
			dl = &g_dlls[g_ndlls];
			usz nl = 0;
			while (nl < 47 && no + nl < n && util::is_print(d[no + nl])) { dl.name[nl] = d[no + nl]; nl++; }
			dl.nlen = nl;
			g_ndlls++;
			char[] dn = dl.name[:nl];
			if (util::contains_ci(dn, "ws2_32") || util::contains_ci(dn, "wininet") || util::contains_ci(dn, "winhttp")
				|| util::contains_ci(dn, "urlmon") || util::contains_ci(dn, "wsock32"))
			{
				g_dll_net = true;
			}
			if (util::contains_ci(dn, "mscoree")) { g_dotnet = true; }
		}

		uint tr = oft;
		if (tr == 0) { tr = ft; }
		usz to = rva_to_off(d, tr);
		if (to == BAD) continue;

		for (usz j = 0; j < 4096; j++)
		{
			usz te = to + j * step;
			if (te + step > n) break;
			uint lo = rd32(d, te);
			uint hi = 0;
			if (g_is64) { hi = rd32(d, te + 4); }
			if (lo == 0 && hi == 0) break;
			g_nfuncs++;
			if (dl != null) { dl.count++; }

			bool ordinal = (lo & 0x80000000) != 0;
			if (g_is64) { ordinal = (hi & 0x80000000) != 0; }
			if (ordinal) continue;

			usz ne = rva_to_off(d, lo & 0x7fffffff);
			if (ne == BAD || ne + 2 >= n) continue;
			usz len = 0;
			while (len < 80 && ne + 2 + len < n && util::is_print(d[ne + 2 + len])) { len++; }
			if (len > 0) { note_api(d[ne + 2:len]); }
		}
	}
}

fn bool cap_active(uint cap)
{
	uint hits = 0;
	usz rows = (usz)CAPAPIS.len;
	for (usz r = 0; r < rows; r++)
	{
		if (CAPAPIS[r].cap == cap && g_chit[r]) { hits++; }
	}
	if (cap == 0 && g_dll_net) { hits++; }
	return hits >= CAP_NEED[cap];
}

// ---- resources ----
fn uint dir_count(char[] d, usz off)
{
	return rd16(d, off + 12) + rd16(d, off + 14);
}

fn void parse_resources(char[] d)
{
	uint rrva = dd_rva(d, 2);
	if (rrva == 0 || dd_size(d, 2) == 0) return;
	usz root = rva_to_off(d, rrva);
	if (root == BAD) return;
	g_rsrc = true;
	usz n = (usz)d.len;

	uint c0 = dir_count(d, root);
	if (c0 > 64) { c0 = 64; }
	for (usz i = 0; i < (usz)c0; i++)
	{
		usz e0 = root + 16 + i * 8;
		uint tname = rd32(d, e0);
		uint o0 = rd32(d, e0 + 4);
		if ((o0 & 0x80000000) == 0) continue;
		uint type_id = 0xFFFFFFFF;
		if ((tname & 0x80000000) == 0) { type_id = tname; }

		usz d1 = root + (usz)(o0 & 0x7fffffff);
		uint c1 = dir_count(d, d1);
		if (c1 > 64) { c1 = 64; }
		for (usz j = 0; j < (usz)c1; j++)
		{
			usz e1 = d1 + 16 + j * 8;
			uint nname = rd32(d, e1);
			uint o1 = rd32(d, e1 + 4);
			if ((o1 & 0x80000000) == 0) continue;
			uint name_id = 0xFFFFFFFF;
			if ((nname & 0x80000000) == 0) { name_id = nname; }

			usz d2 = root + (usz)(o1 & 0x7fffffff);
			uint c2 = dir_count(d, d2);
			if (c2 > 8) { c2 = 8; }
			for (usz k = 0; k < (usz)c2; k++)
			{
				usz e2 = d2 + 16 + k * 8;
				uint o2 = rd32(d, e2 + 4);
				if ((o2 & 0x80000000) != 0) continue;
				usz de = root + (usz)o2;
				uint drva = rd32(d, de);
				uint dsize = rd32(d, de + 4);
				g_res_total++;
				if (g_nres >= 48) continue;

				Res* r = &g_res[g_nres];
				r.type = type_id;
				r.id = name_id;
				r.size = dsize;
				r.foff = rva_to_off(d, drva);
				r.ent = 0;
				r.kind = 0;
				if (r.foff != BAD && dsize > 0)
				{
					usz rsz = (usz)dsize;
					if (r.foff + rsz > n) { rsz = n - r.foff; }
					r.kind = classify(d, r.foff, rsz);
					usz es = rsz;
					if (es > 1048576) { es = 1048576; }
					if (es > 0) { r.ent = util::entropy(d[r.foff:es]); }
				}
				g_nres++;
			}
		}
	}
}

// ---- packing indicators ----
fn void add_ind(String s)
{
	for (uint i = 0; i < g_npack; i++)
	{
		if (g_pack[i] == s) return;
	}
	if (g_npack < 16)
	{
		g_pack[g_npack] = s;
		g_npack++;
	}
}

fn long entry_sec_index()
{
	usz ns = (usz)g_nsecs;
	for (usz i = 0; i < ns; i++)
	{
		uint span = g_secs[i].vsize;
		if (g_secs[i].rsize > span) { span = g_secs[i].rsize; }
		if (g_entry >= g_secs[i].vaddr && g_entry < g_secs[i].vaddr + span) return (long)i;
	}
	return -1;
}

fn void build_indicators()
{
	usz ns = (usz)g_nsecs;
	for (usz i = 0; i < ns; i++)
	{
		char[] nm = g_secs[i].name[:g_secs[i].nlen];
		usz np = (usz)PACKS.len;
		for (usz p = 0; p < np; p++)
		{
			if (util::eq_ci(nm, PACKS[p].name)) { add_ind(PACKS[p].label); }
		}
		bool exec = (g_secs[i].chars & 0x20000000) != 0;
		bool wr = (g_secs[i].chars & 0x80000000) != 0;
		if (g_secs[i].ent >= 7.2 && g_secs[i].rsize >= 1024)
		{
			if (exec)
			{
				if (!g_dotnet) { add_ind("High-entropy executable section"); }
			}
			else
			{
				add_ind("High-entropy data section (encrypted or compressed blob)");
			}
		}
		if (g_secs[i].rsize == 0 && g_secs[i].vsize > 0x1000 && (exec || wr))
		{
			add_ind("Raw size 0 with large virtual size (unpacks at runtime)");
		}
		if (exec && wr) { add_ind("Writable + executable section"); }
	}
	if (!g_dotnet)
	{
		if (g_nfuncs == 0)
		{
			add_ind("No import table");
		}
		else if (g_nfuncs <= 10)
		{
			add_ind("Tiny import table (APIs likely resolved at runtime)");
		}
		long ei = entry_sec_index();
		if (ei < 0)
		{
			add_ind("Entry point outside all sections");
		}
		else if (g_nsecs > 1 && (uint)ei == g_nsecs - 1)
		{
			add_ind("Entry point in the last section");
		}
	}
	if (g_overlay_size >= 1024 && g_overlay_ent >= 7.2)
	{
		add_ind("High-entropy overlay (appended payload or config)");
	}
}

// ---- main entry ----
fn bool parse(char[] d)
{
	g_valid = false;
	usz n = (usz)d.len;
	if (n < 0x100 || d[0] != 'M' || d[1] != 'Z') return false;
	usz peo = (usz)rd32(d, 0x3c);
	if (peo + 0x78 > n) return false;
	if (d[peo] != 'P' || d[peo + 1] != 'E' || d[peo + 2] != 0 || d[peo + 3] != 0) return false;

	g_machine = rd16(d, peo + 4);
	g_nsecs = rd16(d, peo + 6);
	g_timestamp = rd32(d, peo + 8);
	uint optsize = rd16(d, peo + 20);
	g_chars = rd16(d, peo + 22);
	usz opt = peo + 24;
	uint magic = rd16(d, opt);
	if (magic == 0x10b)
	{
		g_is64 = false;
	}
	else if (magic == 0x20b)
	{
		g_is64 = true;
	}
	else
	{
		return false;
	}
	g_entry = rd32(d, opt + 16);
	g_subsystem = rd16(d, opt + 68);
	g_dll = (g_chars & 0x2000) != 0;
	if (g_is64)
	{
		g_dd = opt + 112;
		g_ndd = rd32(d, opt + 108);
	}
	else
	{
		g_dd = opt + 96;
		g_ndd = rd32(d, opt + 92);
	}
	if (g_ndd > 16) { g_ndd = 16; }
	if (g_nsecs == 0 || g_nsecs > 24) return false;

	usz ns = (usz)g_nsecs;
	usz st = opt + (usz)optsize;
	if (st + ns * 40 > n) return false;
	g_headers_end = st + ns * 40;

	usz max_end = g_headers_end;
	for (usz i = 0; i < ns; i++)
	{
		usz so = st + i * 40;
		Section* s = &g_secs[i];
		usz nl = 0;
		while (nl < 8 && d[so + nl] != 0)
		{
			char ch = d[so + nl];
			if (util::is_print(ch))
			{
				s.name[nl] = ch;
			}
			else
			{
				s.name[nl] = '?';
			}
			nl++;
		}
		s.nlen = nl;
		s.vsize = rd32(d, so + 8);
		s.vaddr = rd32(d, so + 12);
		s.rsize = rd32(d, so + 16);
		s.raddr = rd32(d, so + 20);
		s.chars = rd32(d, so + 36);
		s.ent = 0;
		usz ra = (usz)s.raddr;
		usz rs = (usz)s.rsize;
		if (ra < n && rs > 0)
		{
			if (ra + rs > n) { rs = n - ra; }
			s.ent = util::entropy(d[ra:rs]);
		}
		if (ra + (usz)s.rsize > max_end) { max_end = ra + (usz)s.rsize; }
	}

	// overlay (data after the last section; Authenticode certificate excluded)
	g_cert_size = dd_size(d, 4);
	g_cert_off = (usz)dd_rva(d, 4);
	usz ov_end = n;
	if (g_cert_size > 0 && g_cert_off >= max_end && g_cert_off < n) { ov_end = g_cert_off; }
	if (max_end > n) { max_end = n; }
	if (ov_end > max_end)
	{
		g_overlay_off = max_end;
		g_overlay_size = ov_end - max_end;
		usz es = g_overlay_size;
		if (es > 1048576) { es = 1048576; }
		g_overlay_ent = util::entropy(d[g_overlay_off:es]);
		g_overlay_kind = classify(d, g_overlay_off, g_overlay_size);
	}

	if (dd_rva(d, 14) != 0 && dd_size(d, 14) > 0) { g_dotnet = true; }
	g_valid = true;
	parse_imports(d);
	parse_resources(d);
	build_indicators();
	return true;
}

// ---- accessors / labels for the report ----
fn String sec_name(usz i) => (String)g_secs[i].name[:g_secs[i].nlen];
fn String dll_name(usz i) => (String)g_dlls[i].name[:g_dlls[i].nlen];

fn String machine_name()
{
	if (g_machine == 0x14c) return "x86";
	if (g_machine == 0x8664) return "x64";
	if (g_machine == 0x1c0 || g_machine == 0x1c4) return "ARM";
	if (g_machine == 0xaa64) return "ARM64";
	return "unknown arch";
}

fn String subsystem_name()
{
	if (g_subsystem == 2) return "GUI";
	if (g_subsystem == 3) return "console";
	if (g_subsystem == 1) return "native";
	return "other subsystem";
}

fn String res_type_label(uint t)
{
	if (t == 0xFFFFFFFF) return "named";
	if (t == 1) return "CURSOR";
	if (t == 2) return "BITMAP";
	if (t == 3) return "ICON";
	if (t == 4) return "MENU";
	if (t == 5) return "DIALOG";
	if (t == 6) return "STRING";
	if (t == 10) return "RCDATA";
	if (t == 12) return "GROUP_CURSOR";
	if (t == 14) return "GROUP_ICON";
	if (t == 16) return "VERSION";
	if (t == 24) return "MANIFEST";
	return "OTHER";
}

fn String entry_section()
{
	long ei = entry_sec_index();
	if (ei < 0) return "outside sections";
	return sec_name((usz)ei);
}

fn bool ts_plausible() => g_timestamp >= 757382400 && g_timestamp <= 1893456000;

// unix time -> [year, month, day, hour, minute, second]
fn void ts_parts(uint ts, int[6]* out)
{
	long days = (long)ts / 86400;
	long sod = (long)ts % 86400;
	long z = days + 719468;
	long era = z / 146097;
	long doe = z - era * 146097;
	long yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	long y = yoe + era * 400;
	long doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	long mp = (5 * doy + 2) / 153;
	long dd = doy - (153 * mp + 2) / 5 + 1;
	long mm = mp + 3;
	if (mp >= 10) { mm = mp - 9; }
	if (mm <= 2) { y += 1; }
	(*out)[0] = (int)y;
	(*out)[1] = (int)mm;
	(*out)[2] = (int)dd;
	(*out)[3] = (int)(sod / 3600);
	(*out)[4] = (int)((sod % 3600) / 60);
	(*out)[5] = (int)(sod % 60);
}

// which part of the file does an offset fall in (for annotating findings)
fn String region_of(usz off)
{
	if (!g_valid) return "";
	for (uint i = 0; i < g_nres; i++)
	{
		if (g_res[i].foff == BAD) continue;
		if (off >= g_res[i].foff && off < g_res[i].foff + (usz)g_res[i].size)
		{
			if (g_res[i].type == 10) return "resource RCDATA";
			return "resource";
		}
	}
	usz ns = (usz)g_nsecs;
	for (usz i = 0; i < ns; i++)
	{
		usz a = (usz)g_secs[i].raddr;
		if (off >= a && off < a + (usz)g_secs[i].rsize) return sec_name(i);
	}
	if (g_overlay_size > 0 && off >= g_overlay_off && off < g_overlay_off + g_overlay_size) return "overlay";
	if (off < g_headers_end) return "headers";
	return "";
}

fn uint risk_points()
{
	if (!g_valid) return 0;
	uint s = 0;
	if (cap_active(1)) { s += 12; }
	uint p = g_npack;
	if (p > 3) { p = 3; }
	s += p * 5;
	if (g_overlay_kind > 0 && g_overlay_size > 0) { s += 10; }
	for (uint i = 0; i < g_nres; i++)
	{
		if (g_res[i].kind > 0)
		{
			s += 6;
			break;
		}
	}
	return s;
}

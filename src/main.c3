module cfgx_app;
import std::io, std::io::file;
import cfgx::types, cfgx::ui, cfgx::util, cfgx::crypto, cfgx::scanner, cfgx::report, cfgx::pe, cfgx::dotnet, cfgx::xorauto;

fn void usage()
{
	ui::banner();
	io::printn("");
	io::printn("  usage: cfgx <sample> [options]");
	io::printn("");
	io::printn("  --json            machine-readable output (raw values, not defanged)");
	io::printn("  --refang          show IOCs raw instead of defanged");
	io::printn("  --no-color        plain output");
	io::printn("  --private         keep private/reserved IPv4 ranges");
	io::printn("  --min-conf N      minimum confidence 0-100 (default 50, use 40 for deep)");
	io::printn("  --no-xor          skip XOR brute force and automatic repeating-key recovery");
	io::printn("  --xor-key HEX     also try a repeating-XOR key, e.g. 5a3c (found keys are printed in this form)");
	io::printn("  --rc4-key TEXT    also try RC4 with this key");
	io::printn("");
	io::printn("  tip: APK = ZIP. use tools/scan_apk.sh <file.apk> to scan every part.");
	io::printn("  analyse samples inside your isolated lab only. cfgx never executes them.");
	io::printn("");
}

fn int fail(String msg)
{
	io::printfn("cfgx: %s", msg);
	return 1;
}

fn bool parse_hex_key(String s, Options* o)
{
	usz n = (usz)s.len;
	if (n == 0 || n % 2 != 0 || n / 2 > 32) return false;
	for (usz i = 0; i < n; i += 2)
	{
		int a = util::hexval(s[i]);
		int b = util::hexval(s[i + 1]);
		if (a < 0 || b < 0) return false;
		o.xor_key[i / 2] = (char)(a * 16 + b);
	}
	o.xor_key_len = n / 2;
	return true;
}

fn usz count_hits(FindingList* l, uint min_conf)
{
	usz n = 0;
	long total = (long)l.len();
	for (long k = 0; k < total; k++)
	{
		Finding f = (*l)[k];
		if (f.conf >= min_conf) { n++; }
	}
	return n;
}

fn int main(String[] args)
{
	Options o;
	o.xor_brute = true;
	o.min_conf = 50;
	String path = "";

	usz argc = (usz)args.len;
	for (usz i = 1; i < argc; i++)
	{
		String a = args[i];
		if (a == "-h" || a == "--help")
		{
			usage();
			return 0;
		}
		else if (a == "--json")
		{
			o.json = true;
		}
		else if (a == "--no-color")
		{
			o.no_color = true;
		}
		else if (a == "--refang")
		{
			o.refang = true;
		}
		else if (a == "--private")
		{
			o.priv = true;
		}
		else if (a == "--no-xor")
		{
			o.xor_brute = false;
		}
		else if (a == "--min-conf")
		{
			i++;
			if (i >= argc || !util::parse_uint(args[i], &o.min_conf)) return fail("--min-conf needs a number");
		}
		else if (a == "--xor-key")
		{
			i++;
			if (i >= argc || !parse_hex_key(args[i], &o)) return fail("--xor-key needs even-length hex (max 32 bytes)");
		}
		else if (a == "--rc4-key")
		{
			i++;
			if (i >= argc) return fail("--rc4-key needs a value");
			o.rc4_key = args[i];
		}
		else
		{
			path = a;
		}
	}
	if (path.len == 0) { usage(); return 1; }
	if (o.json || o.no_color) { ui::color = false; }

	char[]? loaded = file::load(mem, path);
	if (catch loaded) return fail("cannot read sample");
	char[] data = loaded;
	defer free(data.ptr);

	FindingList findings;
	defer findings.free();

	pe::parse(data);
	dotnet::parse(data);
	dotnet::scan(data, &findings, o.priv);

	if (!o.json)
	{
		report::ui_header(path, data, util::detect_format(data));
		report::ui_pe();
		report::ui_pe_resources();
		report::ui_dotnet();
		report::pipeline_open();
		if (dotnet::g_net) { report::ui_step("dotnet", "#US user strings · managed resources", true); }
	}

	// layer 1: raw strings (ASCII, UTF-16LE) + embedded base64 payloads
	scanner::scan(data, Layer.RAW, 0, &findings, o.priv, true);
	if (!o.json) { report::ui_step("raw", "ascii · utf-16le · base64 payloads", true); }

	// layer 2: single-byte xor brute force (in place, restored afterwards)
	if (o.xor_brute && data.len <= 16 * 1024 * 1024)
	{
		FindingList tmp;
		defer tmp.free();
		uint prev = 0;
		usz hits = 0;
		for (uint k = 1; k < 256; k++)
		{
			crypto::xor1(data, (char)(prev ^ k));
			prev = k;
			tmp.clear();
			scanner::scan(data, Layer.XOR1, k, &tmp, o.priv, false);
			if (count_hits(&tmp, o.min_conf) > 0)
			{
				scanner::scan(data, Layer.XOR1, k, &findings, o.priv, true);
				hits++;
			}
		}
		crypto::xor1(data, (char)prev);
		if (!o.json)
		{
			if (hits > 0)
			{
				report::ui_step("xor-byte", "decoded layer(s) with hits", true);
			}
			else
			{
				report::ui_step("xor-byte", "255 keys tried, no hits", false);
			}
		}

		// layer 2b: automatic recovery of repeating-key XOR (key length 2..32)
		xorauto::run(data, &findings, o.priv);
		if (!o.json) { report::ui_xorauto(); }
	}

	// layer 3: user supplied repeating xor key
	if (o.xor_key_len > 0)
	{
		crypto::xork(data, o.xor_key[:o.xor_key_len]);
		scanner::scan(data, Layer.XORK, 0, &findings, o.priv, true);
		crypto::xork(data, o.xor_key[:o.xor_key_len]);
		if (!o.json) { report::ui_step("xor-key", "user key applied", true); }
	}

	// layer 4: user supplied rc4 key (last, so no restore needed)
	if (o.rc4_key.len > 0)
	{
		crypto::rc4(data, (char[])o.rc4_key);
		scanner::scan(data, Layer.RC4, 0, &findings, o.priv, true);
		if (!o.json) { report::ui_step("rc4", "user key applied", true); }
	}

	if (o.json)
	{
		report::json(path, data, &findings, &o);
		return 0;
	}

	report::pipeline_close();
	report::ui_verdict(&findings, &o);
	report::ui_group("C2 INFRASTRUCTURE", ui::RED, &findings, true, &o);
	report::ui_group("SECRETS & TOKENS", ui::MAG, &findings, false, &o);
	report::ui_behaviors();
	report::ui_footer(&o);
	return 0;
}

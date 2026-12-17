module cfgx::report;
import std::io;
import cfgx::types, cfgx::ui, cfgx::util, cfgx::family, cfgx::behavior, cfgx::pe, cfgx::dotnet, cfgx::xorauto;

fn String region(usz off)
{
	String r = dotnet::region_of(off);
	if (r.len > 0) return r;
	return pe::region_of(off);
}

fn bool is_endpoint(Kind k) => k == Kind.IPV4 || k == Kind.URL || k == Kind.DOMAIN;

fn String kind_color(Kind k)
{
	if (k == Kind.IPV4) return ui::RED;
	if (k == Kind.URL) return ui::YELLOW;
	if (k == Kind.DOMAIN) return ui::CYAN;
	if (k == Kind.TOKEN) return ui::MAG;
	if (k == Kind.WEBHOOK) return ui::MAG;
	if (k == Kind.WALLET) return ui::GREEN;
	return ui::PURPLE;
}

fn String cat_color(String cat)
{
	if (cat == "stealer") return ui::RED;
	if (cat == "persist") return ui::YELLOW;
	if (cat == "exec") return ui::CYAN;
	if (cat == "spy") return ui::MAG;
	if (cat == "evasion") return ui::PURPLE;
	if (cat == "ransom") return ui::RED;
	if (cat == "android") return ui::GREEN;
	return ui::CYAN;
}

fn void ui_header(String path, char[] data, String format)
{
	ui::banner();
	ui::panel_open("SAMPLE", ui::CYAN);
	ui::kv("file", path);
	ui::kv("format", format);
	ui::key("size");
	io::printfn("%d bytes", data.len);

	double h = util::entropy(data);
	String note = "plain / structured";
	String ncol = ui::GREEN;
	if (h >= 7.2)
	{
		if (pe::g_valid && pe::g_dotnet)
		{
			note = "high: compressed data embedded in the assembly (common for .NET)";
			ncol = ui::YELLOW;
		}
		else
		{
			note = "packed or encrypted";
			ncol = ui::RED;
		}
	}
	else if (h >= 6.0)
	{
		note = "compressed / mixed";
		ncol = ui::YELLOW;
	}
	ui::key("entropy");
	io::printfn("%.2f / 8.00  %s%s%s", h, ui::p(ncol), note, ui::p(ui::RST));

	double[64] map;
	util::entropy_map(data, &map);
	ui::key("map");
	foreach (v : map) { ui::spark(v); }
	io::printn("");
	ui::panel_close();

	if (format == "ZIP / APK / JAR")
	{
		io::printfn("  %s⚠ container terdeteksi: ekstrak dulu (unzip) lalu scan classes.dex / assets / res/raw%s", ui::p(ui::YELLOW), ui::p(ui::RST));
	}
}

fn void pipeline_open()
{
	ui::panel_open("PIPELINE", ui::PURPLE);
}

fn void pipeline_close()
{
	ui::panel_close();
}

fn void ui_step(String name, String detail, bool ok)
{
	ui::rail();
	if (ok)
	{
		io::printf("%s◉%s ", ui::p(ui::GREEN), ui::p(ui::RST));
	}
	else
	{
		io::printf("%s○%s ", ui::p(ui::GRAY), ui::p(ui::RST));
	}
	io::printf("%s", name);
	usz nl = (usz)name.len;
	ui::spaces(nl < 12 ? 12 - nl : 1);
	io::printfn("%s%s%s", ui::p(ui::GRAY), detail, ui::p(ui::RST));
}

fn void counts(FindingList* list, uint minc, usz* ep, usz* sec)
{
	*ep = 0;
	*sec = 0;
	long total = (long)list.len();
	for (long k = 0; k < total; k++)
	{
		Finding f = (*list)[k];
		if (f.conf < minc) continue;
		if (is_endpoint(f.kind))
		{
			*ep = *ep + 1;
		}
		else
		{
			*sec = *sec + 1;
		}
	}
}

// risk score: capped contributions, and only findings with confidence >= 75 count,
// so a pile of low-confidence candidates can no longer push the score to 100
fn uint risk_score(FindingList* list, Options* o)
{
	uint s = 0;
	uint bw = behavior::weight() * 2;
	if (bw > 40) { bw = 40; }
	s += bw;
	family::Match[16] m;
	usz n = family::detect(&m);
	if (n > 0)
	{
		if (m[0].score >= 50) { s += 25; } else { s += 10; }
	}
	uint ep = 0;
	uint keys = 0;
	uint toks = 0;
	long total = (long)list.len();
	for (long k = 0; k < total; k++)
	{
		Finding f = (*list)[k];
		if (f.conf < 75 || f.conf < o.min_conf) continue;
		if (is_endpoint(f.kind))
		{
			ep++;
		}
		else if (f.kind == Kind.TOKEN || f.kind == Kind.WEBHOOK)
		{
			toks++;
		}
		else
		{
			keys++;
		}
	}
	if (ep > 3) { ep = 3; }
	if (toks > 2) { toks = 2; }
	if (keys > 3) { keys = 3; }
	s += ep * 8 + toks * 20 + keys * 4;
	s += pe::risk_points();
	s += dotnet::risk_points();
	s += xorauto::risk_points();
	if (s > 100) { s = 100; }
	return s;
}

fn String verdict_label(uint s)
{
	if (s >= 75) return "HIGH RISK";
	if (s >= 50) return "LIKELY MALICIOUS";
	if (s >= 25) return "SUSPICIOUS";
	return "LOW SIGNAL";
}

fn String verdict_bg(uint s)
{
	if (s >= 75) return ui::BG_RED;
	if (s >= 50) return ui::BG_MAG;
	if (s >= 25) return ui::BG_YELLOW;
	return ui::BG_GREEN;
}

fn void ui_verdict(FindingList* list, Options* o)
{
	uint s = risk_score(list, o);
	ui::panel_open("VERDICT", ui::risk_color(s));
	ui::key("risk");
	ui::gauge(s, 24, ui::risk_color(s));
	io::printf("  %s%d/100%s  ", ui::p(ui::BOLD), s, ui::p(ui::RST));
	ui::badge(verdict_bg(s), verdict_label(s));
	io::printn("");

	family::Match[16] m;
	usz n = family::detect(&m);
	ui::key("family");
	if (n == 0)
	{
		io::printfn("%sno known marker matched%s", ui::p(ui::GRAY), ui::p(ui::RST));
	}
	else
	{
		io::printf("%s%s%s %s(%s)%s  ", ui::p(ui::BOLD), m[0].name, ui::p(ui::RST), ui::p(ui::GRAY), m[0].kind, ui::p(ui::RST));
		ui::conf_bar(m[0].score, 10);
		io::printn("");
		for (usz i = 1; i < n; i++)
		{
			ui::key("");
			io::printf("%s%s%s %s(%s)%s  ", ui::p(ui::WHITE), m[i].name, ui::p(ui::RST), ui::p(ui::GRAY), m[i].kind, ui::p(ui::RST));
			ui::conf_bar(m[i].score, 10);
			io::printn("");
		}
	}

	usz ep = 0;
	usz sec = 0;
	counts(list, o.min_conf, &ep, &sec);
	ui::key("signals");
	io::printfn("%d endpoint(s) · %d secret(s) · %d behavior(s)", ep, sec, behavior::hit_count());
	usz hep = 0;
	usz hsec = 0;
	counts(list, 75, &hep, &hsec);
	ui::key("confident");
	io::printfn("%d endpoint(s) · %d secret(s) at 75%% or higher", hep, hsec);
	ui::panel_close();
}

fn void ui_group(String title, String accent, FindingList* list, bool endpoints, Options* o)
{
	ui::panel_open(title, accent);
	usz shown = 0;
	for (int th = 100; th >= (int)o.min_conf; th--)
	{
		long total = (long)list.len();
		for (long k = 0; k < total; k++)
		{
			Finding f = (*list)[k];
			if (is_endpoint(f.kind) != endpoints || (int)f.conf != th) continue;
			shown++;
			ui::rail();
			ui::chip(kind_color(f.kind), f.kind.label());
			if (endpoints || f.kind == Kind.WEBHOOK)
			{
				ui::defanged(f.str(), o.refang);
			}
			else
			{
				io::printf("%s%s%s", ui::p(ui::BOLD), f.str(), ui::p(ui::RST));
			}
			io::printn("");
			ui::rail();
			io::printf("%s╰─%s %s", ui::p(ui::GRAY), ui::p(ui::RST), f.layer.label());
			if (f.layer == Layer.XOR1) { io::printf(" 0x%02x", f.layer_key); }
			if (f.layer == Layer.XORK && f.layer_key > 0) { io::printf(" #%d", f.layer_key); }
			io::printf(" %s·%s @0x%08x", ui::p(ui::GRAY), ui::p(ui::RST), f.offset);
			String rg = region(f.offset);
			if (rg.len > 0) { io::printf(" %s·%s %s%s%s", ui::p(ui::GRAY), ui::p(ui::RST), ui::p(ui::CYAN), rg, ui::p(ui::RST)); }
			io::print("  ");
			ui::conf_bar(f.conf, 10);
			io::printn("");
		}
	}
	if (shown == 0)
	{
		ui::rail();
		io::printfn("%snothing found%s", ui::p(ui::GRAY), ui::p(ui::RST));
	}
	ui::panel_close();
}

fn void ui_behaviors()
{
	ui::panel_open("BEHAVIOR INDICATORS", ui::YELLOW);
	usz n = behavior::total();
	usz shown = 0;
	for (usz i = 0; i < n; i++)
	{
		if (!behavior::is_hit(i)) continue;
		behavior::Beh b = behavior::get(i);
		shown++;
		ui::rail();
		io::printf("%s%s⚑ %s%s", ui::p(ui::BOLD), ui::p(cat_color(b.cat)), b.cat, ui::p(ui::RST));
		usz cl = (usz)b.cat.len;
		ui::spaces(cl < 8 ? 8 - cl : 1);
		io::printf("%s  ", b.label);
		io::printf("%s", ui::p(ui::GRAY));
		ui::repeat("▪", (usz)b.weight);
		io::printfn("%s", ui::p(ui::RST));
	}
	if (shown == 0)
	{
		ui::rail();
		io::printfn("%sno known behavior strings%s", ui::p(ui::GRAY), ui::p(ui::RST));
	}
	ui::panel_close();
}

fn void ui_footer(Options* o)
{
	io::printn("");
	io::print("  ");
	ui::gradient_line(62);
	io::printn("");
	if (!o.refang)
	{
		io::printfn("  %sIOC di-defang (hxxp, [.]). pakai --refang untuk nilai mentah.%s", ui::p(ui::DIM), ui::p(ui::RST));
	}
	io::printn("");
}

fn void json_str(String s)
{
	io::print("\"");
	foreach (c : s)
	{
		if (c == '"' || c == '\\')
		{
			io::printf("\\%c", c);
		}
		else
		{
			io::printf("%c", c);
		}
	}
	io::print("\"");
}

fn void json(String path, char[] data, FindingList* list, Options* o)
{
	io::print("{\"file\":");
	json_str(path);
	io::printf(",\"format\":\"%s\",\"size\":%d,\"entropy\":%.3f,\"risk\":%d,\"pe\":", util::detect_format(data), data.len, util::entropy(data), risk_score(list, o));
	json_pe();
	io::print(",\"dotnet\":");
	json_net();
	io::print(",\"xor_auto\":");
	json_xorauto();
	io::print(",\"families\":[");
	family::Match[16] m;
	usz n = family::detect(&m);
	for (usz i = 0; i < n; i++)
	{
		if (i > 0) { io::print(","); }
		io::printf("{\"name\":\"%s\",\"kind\":\"%s\",\"confidence\":%d}", m[i].name, m[i].kind, m[i].score);
	}
	io::print("],\"behaviors\":[");
	usz bn = behavior::total();
	bool bfirst = true;
	for (usz i = 0; i < bn; i++)
	{
		if (!behavior::is_hit(i)) continue;
		behavior::Beh b = behavior::get(i);
		if (!bfirst) { io::print(","); }
		bfirst = false;
		io::printf("{\"category\":\"%s\",\"label\":\"%s\"}", b.cat, b.label);
	}
	io::print("],\"findings\":[");
	bool first = true;
	long total = (long)list.len();
	for (long k = 0; k < total; k++)
	{
		Finding f = (*list)[k];
		if (f.conf < o.min_conf) continue;
		if (!first) { io::print(","); }
		first = false;
		io::printf("{\"type\":\"%s\",\"value\":", f.kind.json_name());
		json_str(f.str());
		io::printf(",\"layer\":\"%s\",\"key\":%d,\"offset\":%d,\"region\":\"%s\",\"confidence\":%d}", f.layer.label(), f.layer_key, f.offset, region(f.offset), f.conf);
	}
	io::printn("]}");
}


fn String ent_color(double e)
{
	if (e >= 7.2) return ui::RED;
	if (e >= 6.5) return ui::YELLOW;
	return ui::GREEN;
}

fn void ui_pe()
{
	if (!pe::g_valid) return;
	ui::panel_open("PE STRUCTURE", ui::PURPLE);

	ui::key("type");
	String kind = "EXE";
	if (pe::g_dll) { kind = "DLL"; }
	io::printf("%s%s%s %s·%s %s %s·%s %s", ui::p(ui::BOLD), kind, ui::p(ui::RST), ui::p(ui::GRAY), ui::p(ui::RST), pe::machine_name(), ui::p(ui::GRAY), ui::p(ui::RST), pe::subsystem_name());
	if (pe::g_dotnet) { io::printf(" %s·%s %s.NET%s", ui::p(ui::GRAY), ui::p(ui::RST), ui::p(ui::CYAN), ui::p(ui::RST)); }
	io::printn("");

	ui::key("compiled");
	if (pe::g_timestamp == 0)
	{
		io::printfn("%snot set (zeroed)%s", ui::p(ui::YELLOW), ui::p(ui::RST));
	}
	else
	{
		int[6] t;
		pe::ts_parts(pe::g_timestamp, &t);
		io::printf("%04d-%02d-%02d %02d:%02d:%02d UTC", t[0], t[1], t[2], t[3], t[4], t[5]);
		if (!pe::ts_plausible())
		{
			if (pe::g_dotnet)
			{
				io::printf("  %s(.NET deterministic build: not a real date)%s", ui::p(ui::GRAY), ui::p(ui::RST));
			}
			else
			{
				io::printf("  %s(implausible, possibly forged)%s", ui::p(ui::YELLOW), ui::p(ui::RST));
			}
		}
		io::printn("");
	}

	ui::key("entry");
	io::printfn("0x%08x  in %s", pe::g_entry, pe::entry_section());

	ui::key("signature");
	if (pe::g_cert_size > 0)
	{
		io::printfn("Authenticode present %s(not verified)%s", ui::p(ui::GRAY), ui::p(ui::RST));
	}
	else
	{
		io::printfn("%sunsigned%s", ui::p(ui::GRAY), ui::p(ui::RST));
	}

	ui::key("sections");
	io::printfn("%d", pe::g_nsecs);
	usz ns = (usz)pe::g_nsecs;
	for (usz i = 0; i < ns; i++)
	{
		ui::rail();
		io::print("  ");
		String nm = pe::sec_name(i);
		io::printf("%s%s%s", ui::p(ui::WHITE), nm, ui::p(ui::RST));
		usz nl = (usz)nm.len;
		ui::spaces(nl < 9 ? 9 - nl : 1);
		uint kb = (pe::g_secs[i].rsize + 1023) / 1024;
		usz dg = 1;
		uint tmp = kb;
		while (tmp >= 10) { tmp = tmp / 10; dg++; }
		ui::spaces(dg < 6 ? 6 - dg : 0);
		io::printf("%d KB  ", kb);
		double e = pe::g_secs[i].ent;
		uint pct = (uint)(e / 8.0 * 100.0);
		ui::gauge(pct, 8, ent_color(e));
		io::printf(" %s%.2f%s  ", ui::p(ent_color(e)), e, ui::p(ui::RST));
		uint ch = pe::g_secs[i].chars;
		io::printf("%s", ui::p(ui::GRAY));
		if ((ch & 0x40000000) != 0) { io::print("R"); } else { io::print("-"); }
		if ((ch & 0x80000000) != 0) { io::print("W"); } else { io::print("-"); }
		if ((ch & 0x20000000) != 0) { io::print("X"); } else { io::print("-"); }
		io::printfn("%s", ui::p(ui::RST));
	}

	ui::key("overlay");
	if (pe::g_overlay_size == 0)
	{
		io::printfn("%snone%s", ui::p(ui::GRAY), ui::p(ui::RST));
	}
	else
	{
		io::printf("0x%08x · %d bytes · entropy %.2f", pe::g_overlay_off, pe::g_overlay_size, pe::g_overlay_ent);
		String ok = pe::kind_label(pe::g_overlay_kind);
		if (ok.len > 0) { io::printf("  %s⚑ %s%s", ui::p(ui::RED), ok, ui::p(ui::RST)); }
		io::printn("");
	}

	ui::key("imports");
	io::printfn("%d DLL(s) · %d function(s)", pe::g_ndlls, pe::g_nfuncs);
	usz nd = (usz)pe::g_ndlls;
	if (nd > 12) { nd = 12; }
	for (usz i = 0; i < nd; i++)
	{
		ui::rail();
		io::print("  ");
		String dn = pe::dll_name(i);
		io::printf("%s%s%s", ui::p(ui::WHITE), dn, ui::p(ui::RST));
		usz dl = (usz)dn.len;
		ui::spaces(dl < 22 ? 22 - dl : 1);
		io::printfn("%s%d%s", ui::p(ui::GRAY), pe::g_dlls[i].count, ui::p(ui::RST));
	}

	ui::key("capabilities");
	uint caps = 0;
	usz ncap = (usz)pe::CAP_NAMES.len;
	for (usz c = 0; c < ncap; c++)
	{
		if (!pe::cap_active((uint)c)) continue;
		if (caps > 0) { ui::key(""); }
		caps++;
		io::printfn("%s⚑ %s%s", ui::p(ui::YELLOW), pe::CAP_NAMES[c], ui::p(ui::RST));
	}
	if (caps == 0) { io::printfn("%sno notable import combinations%s", ui::p(ui::GRAY), ui::p(ui::RST)); }

	ui::key("packing");
	if (pe::g_npack == 0)
	{
		io::printfn("%sno packing indicators%s", ui::p(ui::GREEN), ui::p(ui::RST));
	}
	else
	{
		io::printfn("%s%d indicator(s)%s", ui::p(ui::YELLOW), pe::g_npack, ui::p(ui::RST));
		for (uint i = 0; i < pe::g_npack; i++)
		{
			ui::rail();
			io::printfn("  %s⚠ %s%s", ui::p(ui::YELLOW), pe::g_pack[i], ui::p(ui::RST));
		}
	}
	ui::panel_close();
}

fn void ui_pe_resources()
{
	if (!pe::g_valid || !pe::g_rsrc) return;
	ui::panel_open("PE RESOURCES", ui::CYAN);
	uint shown = 0;
	uint hidden = 0;
	for (uint i = 0; i < pe::g_nres; i++)
	{
		pe::Res r = pe::g_res[i];
		if (r.type == 1 || r.type == 3 || r.type == 12 || r.type == 14) { hidden++; continue; }
		if (shown >= 16) { hidden++; continue; }
		shown++;
		ui::rail();
		String tl = pe::res_type_label(r.type);
		io::printf("%s%s%s", ui::p(ui::WHITE), tl, ui::p(ui::RST));
		usz tn = (usz)tl.len;
		ui::spaces(tn < 10 ? 10 - tn : 1);
		if (r.id == 0xFFFFFFFF)
		{
			io::print("named  ");
		}
		else
		{
			io::printf("#%d  ", r.id);
		}
		io::printf("%s%d B%s  entropy %.2f", ui::p(ui::GRAY), r.size, ui::p(ui::RST), r.ent);
		String kl = pe::kind_label(r.kind);
		if (kl.len > 0)
		{
			io::printf("  %s⚑ %s%s", ui::p(ui::RED), kl, ui::p(ui::RST));
		}
		else if (r.ent >= 7.2 && r.size >= 256)
		{
			io::printf("  %s⚑ high entropy (encrypted or compressed)%s", ui::p(ui::YELLOW), ui::p(ui::RST));
		}
		else if (r.type == 10 || r.type == 0xFFFFFFFF)
		{
			io::printf("  %scheck manually (possible config)%s", ui::p(ui::GRAY), ui::p(ui::RST));
		}
		io::printn("");
	}
	if (shown == 0)
	{
		ui::rail();
		io::printfn("%sonly icons / cursors%s", ui::p(ui::GRAY), ui::p(ui::RST));
	}
	if (hidden > 0)
	{
		ui::rail();
		io::printfn("%s+%d more (icons, cursors, extras) not shown · total %d%s", ui::p(ui::GRAY), hidden, pe::g_res_total, ui::p(ui::RST));
	}
	ui::panel_close();
}

fn void json_pe()
{
	if (!pe::g_valid)
	{
		io::print("null");
		return;
	}
	String dll = "false";
	if (pe::g_dll) { dll = "true"; }
	String net = "false";
	if (pe::g_dotnet) { net = "true"; }
	io::printf("{\"arch\":\"%s\",\"dll\":%s,\"dotnet\":%s,\"timestamp\":%d,\"entry\":%d,\"sections\":[", pe::machine_name(), dll, net, pe::g_timestamp, pe::g_entry);
	usz ns = (usz)pe::g_nsecs;
	for (usz i = 0; i < ns; i++)
	{
		if (i > 0) { io::print(","); }
		io::printf("{\"name\":");
		json_str(pe::sec_name(i));
		io::printf(",\"raw_size\":%d,\"entropy\":%.3f}", pe::g_secs[i].rsize, pe::g_secs[i].ent);
	}
	io::printf("],\"overlay\":{\"offset\":%d,\"size\":%d,\"entropy\":%.3f},", pe::g_overlay_off, pe::g_overlay_size, pe::g_overlay_ent);
	io::printf("\"imports\":{\"dlls\":%d,\"functions\":%d},\"resources\":%d,\"capabilities\":[", pe::g_ndlls, pe::g_nfuncs, pe::g_res_total);
	bool first = true;
	usz ncap = (usz)pe::CAP_NAMES.len;
	for (usz c = 0; c < ncap; c++)
	{
		if (!pe::cap_active((uint)c)) continue;
		if (!first) { io::print(","); }
		first = false;
		io::printf("\"%s\"", pe::CAP_NAMES[c]);
	}
	io::print("],\"packing\":[");
	for (uint i = 0; i < pe::g_npack; i++)
	{
		if (i > 0) { io::print(","); }
		io::printf("\"%s\"", pe::g_pack[i]);
	}
	io::print("]}");
}


fn void ui_dotnet()
{
	if (!dotnet::g_net) return;
	ui::panel_open(".NET METADATA", ui::CYAN);

	ui::key("runtime");
	io::printf("%s", dotnet::ver());
	if ((dotnet::g_cor_flags & 1) != 0) { io::printf(" %s·%s IL only", ui::p(ui::GRAY), ui::p(ui::RST)); }
	if ((dotnet::g_cor_flags & 2) != 0) { io::printf(" %s·%s 32-bit required", ui::p(ui::GRAY), ui::p(ui::RST)); }
	if ((dotnet::g_cor_flags & 8) != 0) { io::printf(" %s·%s strong-name signed", ui::p(ui::GRAY), ui::p(ui::RST)); }
	io::printn("");

	ui::key("assembly");
	String an = dotnet::asm_name();
	if (an.len > 0)
	{
		io::printf("%s%s%s", ui::p(ui::BOLD), an, ui::p(ui::RST));
	}
	else
	{
		io::printf("%s(unnamed)%s", ui::p(ui::GRAY), ui::p(ui::RST));
	}
	io::printfn("  %s·%s %d types  %s·%s %d methods", ui::p(ui::GRAY), ui::p(ui::RST), dotnet::g_types, ui::p(ui::GRAY), ui::p(ui::RST), dotnet::g_methods);

	ui::key("streams");
	usz ns = (usz)dotnet::g_nstreams;
	for (usz i = 0; i < ns; i++)
	{
		io::printf("%s ", dotnet::stream_name(i));
	}
	io::printn("");

	ui::key("strings");
	io::printfn("%d user strings  %s·%s %d base64-like  %s·%s %d non-text", dotnet::g_us_count, ui::p(ui::GRAY), ui::p(ui::RST), dotnet::g_us_b64, ui::p(ui::GRAY), ui::p(ui::RST), dotnet::g_us_bin);
	usz nn = (usz)dotnet::g_nnotable;
	if (nn > 4) { nn = 4; }
	for (usz i = 0; i < nn; i++)
	{
		ui::rail();
		io::printfn("  %s▸%s %s  %s@0x%08x%s", ui::p(ui::YELLOW), ui::p(ui::RST), dotnet::notable_text(i), ui::p(ui::GRAY), dotnet::g_notable[i].off, ui::p(ui::RST));
	}

	ui::key("protection");
	if (dotnet::g_nobf == 0 && !dotnet::g_few_strings)
	{
		io::printfn("%sno obfuscator signature found%s", ui::p(ui::GRAY), ui::p(ui::RST));
	}
	else
	{
		io::printn("");
		for (uint i = 0; i < dotnet::g_nobf; i++)
		{
			ui::rail();
			io::printfn("  %s⚠ obfuscator: %s%s", ui::p(ui::YELLOW), dotnet::g_obf[i], ui::p(ui::RST));
		}
		if (dotnet::g_few_strings)
		{
			ui::rail();
			io::printfn("  %s⚠ very few user strings: they may be encrypted and decoded at runtime%s", ui::p(ui::YELLOW), ui::p(ui::RST));
		}
	}

	ui::key("resources");
	io::printfn("%d managed resource(s)", dotnet::g_nres_total);
	usz nr = (usz)dotnet::g_nnres;
	if (nr > 12) { nr = 12; }
	for (usz i = 0; i < nr; i++)
	{
		ui::rail();
		io::print("  ");
		String rn = dotnet::res_name(i);
		io::printf("%s%s%s", ui::p(ui::WHITE), rn, ui::p(ui::RST));
		usz rl = (usz)rn.len;
		ui::spaces(rl < 30 ? 30 - rl : 2);
		if (!dotnet::g_nres[i].embedded)
		{
			io::printf("%slinked / external%s", ui::p(ui::GRAY), ui::p(ui::RST));
		}
		else
		{
			io::printf("%s%d B%s  entropy %.2f", ui::p(ui::GRAY), dotnet::g_nres[i].size, ui::p(ui::RST), dotnet::g_nres[i].ent);
			String kl = dotnet::kind_label(dotnet::g_nres[i].kind);
			if (dotnet::g_nres[i].kind == 5)
			{
				io::printf("  %s%s (compressed assembly)%s", ui::p(ui::CYAN), kl, ui::p(ui::RST));
			}
			else if (dotnet::g_nres[i].kind >= 1 && dotnet::g_nres[i].kind <= 3)
			{
				io::printf("  %s⚑ %s%s", ui::p(ui::RED), kl, ui::p(ui::RST));
			}
			else if (dotnet::g_nres[i].ent >= 7.2 && dotnet::g_nres[i].size >= 256)
			{
				io::printf("  %s⚑ high entropy (encrypted payload or config?)%s", ui::p(ui::YELLOW), ui::p(ui::RST));
			}
			else if (kl.len > 0)
			{
				io::printf("  %s%s%s", ui::p(ui::GRAY), kl, ui::p(ui::RST));
			}
		}
		io::printn("");
	}
	ui::panel_close();
}

fn void json_net()
{
	if (!dotnet::g_net)
	{
		io::print("null");
		return;
	}
	io::printf("{\"runtime\":\"%s\",\"assembly\":", dotnet::ver());
	json_str(dotnet::asm_name());
	io::printf(",\"types\":%d,\"methods\":%d,\"user_strings\":%d,\"base64_like_strings\":%d,\"obfuscators\":[", dotnet::g_types, dotnet::g_methods, dotnet::g_us_count, dotnet::g_us_b64);
	for (uint i = 0; i < dotnet::g_nobf; i++)
	{
		if (i > 0) { io::print(","); }
		io::printf("\"%s\"", dotnet::g_obf[i]);
	}
	io::print("],\"resources\":[");
	for (uint i = 0; i < dotnet::g_nnres; i++)
	{
		if (i > 0) { io::print(","); }
		io::print("{\"name\":");
		json_str(dotnet::res_name(i));
		io::printf(",\"size\":%d,\"entropy\":%.3f,\"embedded\":", dotnet::g_nres[i].size, dotnet::g_nres[i].ent);
		if (dotnet::g_nres[i].embedded) { io::print("true}"); } else { io::print("false}"); }
	}
	io::print("]}");
}


fn void print_key_hex(char[] key, uint kl, usz shift)
{
	for (uint j = 0; j < kl; j++)
	{
		io::printf("%02x", (uint)key[(shift + (usz)j) % (usz)kl]);
	}
}

fn void ui_xorauto()
{
	uint kept = xorauto::kept_count();
	if (kept == 0)
	{
		ui_step("xor-auto", "no repeating-key XOR found", false);
		return;
	}
	ui::rail();
	io::printf("%s◉%s xor-auto    ", ui::p(ui::GREEN), ui::p(ui::RST));
	io::printfn("%s%d repeating-key candidate(s) recovered%s", ui::p(ui::GRAY), kept, ui::p(ui::RST));
	for (uint i = 0; i < xorauto::g_ncands; i++)
	{
		xorauto::Cand c = xorauto::g_cands[i];
		if (!c.keep) continue;
		ui::rail();
		io::printf("   %s#%d%s  %skey%s ", ui::p(ui::YELLOW), i + 1, ui::p(ui::RST), ui::p(ui::GRAY), ui::p(ui::RST));
		io::printf("%s", ui::p(ui::BOLD));
		print_key_hex(c.key[:c.len], c.len, 0);
		io::printf("%s", ui::p(ui::RST));
		io::printf(" %s· len %d ·%s %s", ui::p(ui::GRAY), c.len, ui::p(ui::RST), xorauto::method_label(c.method));
		if (c.ispe) { io::printf("  %s⚑ embedded PE at 0x%08x%s", ui::p(ui::RED), c.blob, ui::p(ui::RST)); }
		io::printfn("  %s%d finding(s)%s", ui::p(ui::GRAY), c.nfind, ui::p(ui::RST));
		if (c.ispe)
		{
			ui::rail();
			io::printf("      %skey as applied from the PE start:%s ", ui::p(ui::GRAY), ui::p(ui::RST));
			print_key_hex(c.key[:c.len], c.len, c.blob);
			io::printn("");
		}
	}
	ui::rail();
	io::printfn("   %skeys are aligned to file offset 0: reuse with --xor-key%s", ui::p(ui::GRAY), ui::p(ui::RST));
}

fn void json_xorauto()
{
	io::print("[");
	bool first = true;
	for (uint i = 0; i < xorauto::g_ncands; i++)
	{
		xorauto::Cand c = xorauto::g_cands[i];
		if (!c.keep) continue;
		if (!first) { io::print(","); }
		first = false;
		io::print("{\"key\":\"");
		print_key_hex(c.key[:c.len], c.len, 0);
		io::printf("\",\"length\":%d,\"method\":\"%s\",\"offset\":%d,\"embedded_pe\":", c.len, xorauto::method_label(c.method), c.pos);
		if (c.ispe) { io::print("true"); } else { io::print("false"); }
		io::printf(",\"pe_offset\":%d,\"findings\":%d}", c.blob, c.nfind);
	}
	io::print("]");
}

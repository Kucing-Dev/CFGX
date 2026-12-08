module cfgx::report;
import std::io;
import cfgx::types, cfgx::ui, cfgx::util, cfgx::family, cfgx::behavior;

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
		note = "packed or encrypted";
		ncol = ui::RED;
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

fn void counts(FindingList* list, Options* o, usz* ep, usz* sec)
{
	*ep = 0;
	*sec = 0;
	long total = (long)list.len();
	for (long k = 0; k < total; k++)
	{
		Finding f = (*list)[k];
		if (f.conf < o.min_conf) continue;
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

fn uint risk_score(FindingList* list, Options* o)
{
	uint s = behavior::weight() * 4;
	family::Match[16] m;
	usz n = family::detect(&m);
	if (n > 0)
	{
		if (m[0].score >= 50) { s += 25; } else { s += 10; }
	}
	uint ep = 0;
	long total = (long)list.len();
	for (long k = 0; k < total; k++)
	{
		Finding f = (*list)[k];
		if (f.conf < o.min_conf) continue;
		if (is_endpoint(f.kind))
		{
			ep++;
		}
		else if (f.kind == Kind.TOKEN || f.kind == Kind.WEBHOOK)
		{
			s += 20;
		}
		else
		{
			s += 4;
		}
	}
	if (ep > 4) { ep = 4; }
	s += ep * 8;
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
	counts(list, o, &ep, &sec);
	ui::key("signals");
	io::printfn("%d endpoint(s) · %d secret(s) · %d behavior(s)", ep, sec, behavior::hit_count());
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
			io::printf(" %s·%s @0x%08x  ", ui::p(ui::GRAY), ui::p(ui::RST), f.offset);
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
	io::printf(",\"format\":\"%s\",\"size\":%d,\"entropy\":%.3f,\"risk\":%d,\"families\":[", util::detect_format(data), data.len, util::entropy(data), risk_score(list, o));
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
		io::printf(",\"layer\":\"%s\",\"key\":%d,\"offset\":%d,\"confidence\":%d}", f.layer.label(), f.layer_key, f.offset, f.conf);
	}
	io::printn("]}");
}

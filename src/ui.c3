module cfgx::ui;
import std::io;
import cfgx::util;

bool color = true;

const String RST = "\x1b[0m";
const String BOLD = "\x1b[1m";
const String DIM = "\x1b[2m";

const String CYAN = "\x1b[38;2;0;229;255m";
const String MAG = "\x1b[38;2;255;64;200m";
const String PURPLE = "\x1b[38;2;168;85;247m";
const String GREEN = "\x1b[38;2;57;255;150m";
const String YELLOW = "\x1b[38;2;255;214;10m";
const String RED = "\x1b[38;2;255;70;90m";
const String GRAY = "\x1b[38;2;120;130;150m";
const String WHITE = "\x1b[38;2;230;235;245m";
const String INK = "\x1b[38;2;10;14;26m";

const String BG_GREEN = "\x1b[48;2;57;255;150m";
const String BG_YELLOW = "\x1b[48;2;255;214;10m";
const String BG_RED = "\x1b[48;2;255;70;90m";
const String BG_MAG = "\x1b[48;2;255;64;200m";

const String[6] ROWC = {
	"\x1b[38;2;0;229;255m",
	"\x1b[38;2;56;189;248m",
	"\x1b[38;2;99;155;255m",
	"\x1b[38;2;139;120;255m",
	"\x1b[38;2;190;90;250m",
	"\x1b[38;2;255;64;200m",
};

const String[6] LOGO = {
	" ██████╗███████╗ ██████╗ ██╗  ██╗",
	"██╔════╝██╔════╝██╔════╝ ╚██╗██╔╝",
	"██║     █████╗  ██║  ███╗ ╚███╔╝ ",
	"██║     ██╔══╝  ██║   ██║ ██╔██╗ ",
	"╚██████╗██║     ╚██████╔╝██╔╝ ██╗",
	" ╚═════╝╚═╝      ╚═════╝ ╚═╝  ╚═╝",
};

const String[8] BLOCKS = { "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█" };

fn String p(String code) => color ? code : "";

fn void spaces(usz n)
{
	for (usz i = 0; i < n; i++) { io::print(" "); }
}

fn void repeat(String s, usz n)
{
	for (usz i = 0; i < n; i++) { io::print(s); }
}

fn void gradient_line(usz n)
{
	for (usz i = 0; i < n; i++)
	{
		usz idx = i * 6 / n;
		io::printf("%s━", p(ROWC[idx]));
	}
	io::printf("%s", p(RST));
}

fn void banner()
{
	io::printn("");
	for (usz i = 0; i < 6; i++)
	{
		io::printfn("  %s%s%s", p(ROWC[i]), LOGO[i], p(RST));
	}
	io::printn("");
	io::printfn("  %s%sMALWARE CONFIG EXTRACTOR%s  %s·  static analysis  ·  never executes samples  ·  v0.3%s", p(BOLD), p(WHITE), p(RST), p(GRAY), p(RST));
	io::print("  ");
	gradient_line(62);
	io::printn("");
}

fn void panel_open(String title, String code)
{
	io::printn("");
	io::printf("  %s┏━%s %s%s%s%s ", p(code), p(RST), p(BOLD), p(code), title, p(RST));
	usz tl = util::vis_len(title);
	io::printf("%s", p(code));
	repeat("━", tl < 54 ? 54 - tl : 1);
	io::printfn("%s", p(RST));
}

fn void panel_close()
{
	io::printf("  %s┗", p(GRAY));
	repeat("━", 58);
	io::printfn("%s", p(RST));
}

fn void rail()
{
	io::printf("  %s┃%s ", p(GRAY), p(RST));
}

fn void key(String k)
{
	rail();
	io::printf("%s%s%s", p(GRAY), k, p(RST));
	usz kl = (usz)k.len;
	spaces(kl < 10 ? 10 - kl : 1);
}

fn void kv(String k, String v)
{
	key(k);
	io::printfn("%s", v);
}

fn void chip(String code, String label)
{
	io::printf("%s%s◆ %s%s", p(BOLD), p(code), label, p(RST));
	usz l = (usz)label.len;
	spaces(l < 10 ? 10 - l : 1);
}

fn void badge(String bg, String label)
{
	if (color)
	{
		io::printf("%s%s%s %s %s", bg, INK, BOLD, label, RST);
	}
	else
	{
		io::printf("[%s]", label);
	}
}

fn void gauge(uint pct, usz width, String code)
{
	usz filled = (usz)pct * width / 100;
	if (filled > width) { filled = width; }
	io::printf("%s", p(code));
	repeat("▰", filled);
	io::printf("%s", p(GRAY));
	repeat("▱", width - filled);
	io::printf("%s", p(RST));
}

fn String conf_color(uint pct)
{
	if (pct >= 75) return GREEN;
	if (pct >= 50) return YELLOW;
	return RED;
}

fn String risk_color(uint pct)
{
	if (pct >= 75) return RED;
	if (pct >= 50) return MAG;
	if (pct >= 25) return YELLOW;
	return GREEN;
}

fn void conf_bar(uint pct, usz width)
{
	gauge(pct, width, conf_color(pct));
	io::printf(" %s%d%%%s", p(GRAY), pct, p(RST));
}

fn void spark(double h)
{
	int lvl = (int)(h / 8.0 * 7.0 + 0.5);
	if (lvl < 0) { lvl = 0; }
	if (lvl > 7) { lvl = 7; }
	String code = CYAN;
	if (h >= 7.2)
	{
		code = RED;
	}
	else if (h >= 6.0)
	{
		code = YELLOW;
	}
	else if (h < 3.0)
	{
		code = GRAY;
	}
	io::printf("%s%s%s", p(code), BLOCKS[lvl], p(RST));
}

// prints a value, optionally defanged (dots -> [.], http -> hxxp)
fn void defanged(String s, bool refang)
{
	if (refang) { io::printf("%s", s); return; }
	usz n = (usz)s.len;
	usz i = 0;
	if (n >= 4 && (s[0] | 0x20) == 'h' && (s[1] | 0x20) == 't' && (s[2] | 0x20) == 't' && (s[3] | 0x20) == 'p')
	{
		io::print("hxxp");
		i = 4;
	}
	for (; i < n; i++)
	{
		if (s[i] == '.')
		{
			io::print("[.]");
		}
		else
		{
			io::printf("%c", s[i]);
		}
	}
}

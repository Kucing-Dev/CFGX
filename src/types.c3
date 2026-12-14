module cfgx::types;
import std::collections::list;

enum Kind : int
{
	IPV4,
	URL,
	DOMAIN,
	KEY_HEX,
	KEY_B64,
	TOKEN,
	WEBHOOK,
	WALLET,
}

enum Layer : int
{
	RAW,
	XOR1,
	XORK,
	RC4,
	B64,
	NETUS,
	NETRES,
}

struct Finding
{
	Kind kind;
	Layer layer;
	uint layer_key;
	usz offset;
	uint conf;
	char[128] text;
	usz tlen;
}

alias FindingList = List{Finding};

fn void Finding.set(&self, char[] s)
{
	usz n = (usz)s.len;
	if (n > 127) { n = 127; }
	for (usz i = 0; i < n; i++) { self.text[i] = s[i]; }
	self.tlen = n;
}

fn char[] Finding.bytes(&self) => self.text[:self.tlen];
fn String Finding.str(&self) => (String)self.text[:self.tlen];

fn String Kind.label(self)
{
	if (self == Kind.IPV4) return "C2 IP";
	if (self == Kind.URL) return "URL";
	if (self == Kind.DOMAIN) return "DOMAIN";
	if (self == Kind.KEY_HEX) return "KEY HEX";
	if (self == Kind.KEY_B64) return "KEY B64";
	if (self == Kind.TOKEN) return "BOT TOKEN";
	if (self == Kind.WEBHOOK) return "WEBHOOK";
	return "WALLET";
}

fn String Kind.json_name(self)
{
	if (self == Kind.IPV4) return "ipv4";
	if (self == Kind.URL) return "url";
	if (self == Kind.DOMAIN) return "domain";
	if (self == Kind.KEY_HEX) return "key_hex";
	if (self == Kind.KEY_B64) return "key_b64";
	if (self == Kind.TOKEN) return "bot_token";
	if (self == Kind.WEBHOOK) return "webhook";
	return "wallet";
}

fn String Layer.label(self)
{
	if (self == Layer.RAW) return "raw";
	if (self == Layer.XOR1) return "xor-byte";
	if (self == Layer.XORK) return "xor-key";
	if (self == Layer.RC4) return "rc4";
	if (self == Layer.NETUS) return "net-us";
	if (self == Layer.NETRES) return "net-res";
	return "base64";
}

struct Options
{
	bool json;
	bool no_color;
	bool refang;
	bool priv;
	bool xor_brute;
	uint min_conf;
	char[32] xor_key;
	usz xor_key_len;
	String rc4_key;
}

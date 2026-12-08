module cfgx::crypto;

// all transforms are symmetric and operate in-place

fn void xor1(char[] d, char key)
{
	usz n = (usz)d.len;
	for (usz i = 0; i < n; i++) { d[i] = d[i] ^ key; }
}

fn void xork(char[] d, char[] key)
{
	if (key.len == 0) return;
	usz kl = (usz)key.len;
	usz n = (usz)d.len;
	for (usz i = 0; i < n; i++) { d[i] = d[i] ^ key[i % kl]; }
}

fn void rc4(char[] d, char[] key)
{
	if (key.len == 0) return;
	usz kl = (usz)key.len;
	usz n = (usz)d.len;
	char[256] s;
	for (usz i = 0; i < 256; i++) { s[i] = (char)i; }
	usz j = 0;
	for (usz i = 0; i < 256; i++)
	{
		j = (j + s[i] + key[i % kl]) & 0xff;
		char t = s[i];
		s[i] = s[j];
		s[j] = t;
	}
	usz a = 0;
	usz b = 0;
	for (usz m = 0; m < n; m++)
	{
		a = (a + 1) & 0xff;
		b = (b + s[a]) & 0xff;
		char t = s[a];
		s[a] = s[b];
		s[b] = t;
		d[m] = d[m] ^ s[(char)(s[a] + s[b])];
	}
}

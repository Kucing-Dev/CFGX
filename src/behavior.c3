module cfgx::behavior;
import cfgx::util;

// Behavior indicators: strings that real RATs / stealers / droppers carry.
// Add rows freely: { category, label, needle (case-insensitive), weight 1-3 }

struct Beh
{
	String cat;
	String label;
	String needle;
	uint weight;
}

const Beh[*] BEHS = {
	{ "stealer", "Browser credential store",   "Login Data",                      3 },
	{ "stealer", "Firefox credentials",        "logins.json",                     3 },
	{ "stealer", "Firefox key database",       "key4.db",                         3 },
	{ "stealer", "Crypto wallet file",         "wallet.dat",                      3 },
	{ "stealer", "Telegram session data",      "tdata",                           2 },
	{ "stealer", "Chromium master key",        "Local State",                     1 },
	{ "persist", "Run-key persistence",        "CurrentVersion\\Run",             3 },
	{ "persist", "Scheduled task",             "schtasks",                        2 },
	{ "persist", "Cron persistence",           "crontab",                         2 },
	{ "exec",    "Encoded PowerShell",         "-EncodedCommand",                 3 },
	{ "exec",    "Hidden PowerShell window",   "WindowStyle Hidden",              3 },
	{ "exec",    "Shell command exec",         "cmd.exe /c",                      2 },
	{ "spy",     "Keylogging API",             "GetAsyncKeyState",                3 },
	{ "spy",     "Keyboard hook",              "SetWindowsHookEx",                3 },
	{ "spy",     "Screen capture",             "CopyFromScreen",                  2 },
	{ "spy",     "Clipboard access",           "GetClipboardData",                2 },
	{ "evasion", "Debugger check",             "IsDebuggerPresent",               2 },
	{ "evasion", "Sandboxie probe",            "SbieDll.dll",                     3 },
	{ "evasion", "VirtualBox detection",       "VBoxService",                     3 },
	{ "evasion", "VMware detection",           "vmtoolsd",                        2 },
	{ "ransom",  "Shadow copy wipe",           "vssadmin",                        3 },
	{ "ransom",  "Shadow copy delete",         "delete shadows",                  3 },
	{ "android", "SMS interception",           "android.permission.RECEIVE_SMS",  3 },
	{ "android", "SMS reading",                "android.permission.READ_SMS",     3 },
	{ "android", "SMS sending",                "android.permission.SEND_SMS",     2 },
	{ "android", "Accessibility abuse",        "BIND_ACCESSIBILITY_SERVICE",      3 },
	{ "android", "Screen overlay",             "SYSTEM_ALERT_WINDOW",             2 },
	{ "android", "Device admin",               "BIND_DEVICE_ADMIN",               3 },
	{ "android", "Install packages",           "REQUEST_INSTALL_PACKAGES",        2 },
	{ "android", "Call log access",            "READ_CALL_LOG",                   2 },
	{ "android", "Contact harvesting",         "android.permission.READ_CONTACTS", 1 },
	{ "android", "Screen recording",           "MediaProjection",                 2 },
	{ "android", "Dynamic code loading",       "DexClassLoader",                  2 },
	{ "linux",   "Shadow file access",         "/etc/shadow",                     2 },
	{ "linux",   "SSH authorized_keys",        ".ssh/authorized_keys",            2 },
	{ "net",     "Reverse shell (sh -i)",      "/bin/sh -i",                      3 },
	{ "net",     "Reverse shell (/dev/tcp)",   "/dev/tcp/",                       3 },
};

bool[96] bhit;

fn usz total() => (usz)BEHS.len;
fn bool is_hit(usz i) => bhit[i];
fn Beh get(usz i) => BEHS[i];

fn void feed(char[] run)
{
	usz n = (usz)BEHS.len;
	for (usz i = 0; i < n; i++)
	{
		if (bhit[i]) continue;
		if (util::contains_ci(run, BEHS[i].needle)) { bhit[i] = true; }
	}
}

fn uint weight()
{
	uint w = 0;
	usz n = (usz)BEHS.len;
	for (usz i = 0; i < n; i++)
	{
		if (bhit[i]) { w += BEHS[i].weight; }
	}
	return w;
}

fn usz hit_count()
{
	usz c = 0;
	usz n = (usz)BEHS.len;
	for (usz i = 0; i < n; i++)
	{
		if (bhit[i]) { c++; }
	}
	return c;
}

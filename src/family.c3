module cfgx::family;
import cfgx::util;

// ---------------------------------------------------------------
//  Family registry. Heuristic marker strings only: extend this table
//  with markers you confirm from your own samples / threat reports.
//  Add a row to MARKERS (and the name to NAMES) to register a family.
// ---------------------------------------------------------------

struct Marker
{
	String family;
	String kind;
	String needle;
	uint weight;
}

const String[*] NAMES = { "AsyncRAT", "Quasar", "Remcos", "njRAT", "RedLine", "Raccoon", "AgentTesla", "Lumma", "Pulsar" };

const Marker[*] MARKERS = {
	{ "AsyncRAT",   "rat",     "AsyncClient",           3 },
	{ "AsyncRAT",   "rat",     "Async RAT",             3 },
	{ "Quasar",     "rat",     "Quasar.Client",         3 },
	{ "Quasar",     "rat",     "Quasar Client Startup", 3 },
	{ "Quasar",     "rat",     "xClient",               2 },
	{ "Quasar",     "rat",     "Quasar.Common",         2 },
	{ "Pulsar",     "rat",     "Pulsar.Client",         3 },
	{ "Pulsar",     "rat",     "Pulsar.Common",         3 },
	{ "Remcos",     "rat",     "Remcos",                3 },
	{ "Remcos",     "rat",     "Breaking-Security.Net", 3 },
	{ "njRAT",      "rat",     "njRAT",                 3 },
	{ "RedLine",    "stealer", "RedLine",               3 },
	{ "Raccoon",    "stealer", "Raccoon",               3 },
	{ "Raccoon",    "stealer", "machineId=",            2 },
	{ "Raccoon",    "stealer", "configId=",             2 },
	{ "AgentTesla", "stealer", "AgentTesla",            3 },
	{ "AgentTesla", "stealer", "Agent Tesla",           3 },
	{ "Lumma",      "stealer", "LummaC2",               3 },
};

bool[64] hit;

struct Match
{
	String name;
	String kind;
	uint score;
}

fn void feed(char[] run)
{
	foreach (i, m : MARKERS)
	{
		if (hit[i]) continue;
		if (util::contains_ci(run, m.needle)) hit[i] = true;
	}
}

fn usz detect(Match[16]* out)
{
	usz count = 0;
	foreach (name : NAMES)
	{
		uint total = 0;
		uint got = 0;
		String kind = "";
		foreach (i, m : MARKERS)
		{
			if (m.family != name) continue;
			total += m.weight;
			kind = m.kind;
			if (hit[i]) got += m.weight;
		}
		if (got == 0 || total == 0 || count >= 16) continue;
		Match mt;
		mt.name = name;
		mt.kind = kind;
		mt.score = got * 100 / total;
		(*out)[count] = mt;
		count++;
	}
	// sort by score, descending
	for (usz i = 0; i < count; i++)
	{
		for (usz j = i + 1; j < count; j++)
		{
			if ((*out)[j].score > (*out)[i].score)
			{
				Match t = (*out)[i];
				(*out)[i] = (*out)[j];
				(*out)[j] = t;
			}
		}
	}
	return count;
}

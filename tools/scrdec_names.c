// scrdec: name sources (script names, hash dictionaries, natives, engine methods).
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "scrdec.h"

#define HASH_MAP_BITS 20
#define HASH_MAP_SIZE (1u << HASH_MAP_BITS)
#define MAX_NAME 160
#define MAX_TEXT 96 // bytes of English text shown in a comment
#define MAX_ENGINE_TYPES 256
#define MAX_ENGINE_METHODS 128
#define MAX_SCRIPT_NAMES 1024

typedef struct {
	uint64_t key;
	int used;
	char *name;
} NameSlot;

static NameSlot *g_hash_names;     // joaat -> name
static NameSlot *g_text_labels;    // localization label hash -> quoted English text
static NameSlot *g_script_context; // script offset << 32 | hash -> name and script data context
static NameSlot *g_native_names;   // rva -> name
static uint32_t g_current_script;  // file offset of the script being decompiled

typedef struct {
	int argc, retc, valid;
	uint32_t ret_type, name_hash;
} EngineMethod;

static EngineMethod g_engine[MAX_ENGINE_TYPES][MAX_ENGINE_METHODS];

typedef struct {
	int parent, own, valid;
	uint32_t name_hash;
} EngineType;

static EngineType g_engine_types[MAX_ENGINE_TYPES];

typedef struct {
	uint32_t file_off;
	char name[64];
	char status[96];
} ScriptName;

static ScriptName g_script_names[MAX_SCRIPT_NAMES];
static int g_nscript_names;

uint32_t joaat(const char *s) {
	uint32_t h = 0;
	for (; *s; s++) {
		h += (uint8_t)tolower((uint8_t)*s);
		h += h << 10;
		h ^= h >> 6;
	}
	h += h << 3;
	h ^= h >> 11;
	return h + (h << 15);
}

// Inserts unless the key is already named (first source wins).
static uint32_t slot_of(uint64_t key) { return (uint32_t)((key * 0x9E3779B97F4A7C15ull) >> (64 - HASH_MAP_BITS)); }

static void map_put(NameSlot **map, uint64_t key, const char *name) {
	if (!*map) {
		*map = calloc(HASH_MAP_SIZE, sizeof(NameSlot));
	}
	uint32_t h = slot_of(key);
	for (uint32_t i = 0; i < HASH_MAP_SIZE; i++, h = (h + 1) & (HASH_MAP_SIZE - 1)) {
		NameSlot *s = &(*map)[h];
		if (s->used && s->key == key) {
			return;
		}
		if (s->used) {
			continue;
		}
		s->used = 1;
		s->key = key;
		s->name = strdup(name);
		return;
	}
}

static const char *map_get(const NameSlot *map, uint64_t key) {
	if (!map) {
		return NULL;
	}
	uint32_t h = slot_of(key);
	for (uint32_t i = 0; i < HASH_MAP_SIZE; i++, h = (h + 1) & (HASH_MAP_SIZE - 1)) {
		const NameSlot *s = &map[h];
		if (!s->used) {
			return NULL;
		}
		if (s->key == key) {
			return s->name;
		}
	}
	return NULL;
}

static void chomp(char *s) {
	size_t n = strlen(s);
	while (n && (s[n - 1] == '\n' || s[n - 1] == '\r')) {
		s[--n] = 0;
	}
}

// Splits a tab-separated line in place; returns the field count.
static int split_tabs(char *line, char **f, int max) {
	int n = 0;
	f[n++] = line;
	for (char *p = line; *p && n < max; p++) {
		if (*p == '\t') {
			*p = 0;
			f[n++] = p + 1;
		}
	}
	return n;
}

// script_names.tsv: script_file, name_hash, name, source
int names_load_script_names(const char *path) {
	FILE *f = fopen(path, "r");
	if (!f) {
		perror(path);
		return -1;
	}
	char line[512];
	char *fld[8];
	while (fgets(line, sizeof(line), f) && g_nscript_names < MAX_SCRIPT_NAMES) {
		chomp(line);
		if (strncmp(line, "0x", 2) || split_tabs(line, fld, 8) < 4) {
			continue;
		}
		ScriptName *s = &g_script_names[g_nscript_names++];
		s->file_off = (uint32_t)strtoul(fld[0], NULL, 16);
		snprintf(s->name, sizeof(s->name), "%s", fld[2]);
		snprintf(s->status, sizeof(s->status), "%s", fld[3]);
		if (strcmp(fld[2], "-")) {
			char tag[MAX_NAME];
			snprintf(tag, sizeof(tag), "script:%s", fld[2]);
			map_put(&g_hash_names, (uint32_t)strtoul(fld[1], NULL, 16), tag);
		}
	}
	fclose(f);
	return g_nscript_names;
}

const char *script_name_for(uint32_t file_off, char *status, size_t status_len) {
	for (int i = 0; i < g_nscript_names; i++) {
		if (g_script_names[i].file_off != file_off) {
			continue;
		}
		snprintf(status, status_len, "%s", g_script_names[i].status);
		return g_script_names[i].name;
	}
	snprintf(status, status_len, "unnamed");
	return "-";
}

// hashnames.tsv: <hex hash>\t<name>[\t...]
int names_load_hash_tsv(const char *path) {
	FILE *f = fopen(path, "r");
	if (!f) {
		perror(path);
		return -1;
	}
	char line[512];
	char *fld[4];
	int n = 0;
	while (fgets(line, sizeof(line), f)) {
		chomp(line);
		if (split_tabs(line, fld, 4) < 2 || !isxdigit((uint8_t)fld[0][0]) || !fld[1][0]) {
			continue;
		}
		map_put(&g_hash_names, (uint32_t)strtoul(fld[0], NULL, 16), fld[1]);
		n++;
	}
	fclose(f);
	return n;
}

// One name per line; hashed with lowercase joaat.
int names_load_words(const char *path) {
	FILE *f = fopen(path, "r");
	if (!f) {
		perror(path);
		return -1;
	}
	char line[512];
	int n = 0;
	while (fgets(line, sizeof(line), f)) {
		chomp(line);
		if (!line[0] || strlen(line) >= MAX_NAME) {
			continue;
		}
		map_put(&g_hash_names, joaat(line), line);
		n++;
	}
	fclose(f);
	return n;
}

/* Text as a one-line comment: format codes (~o~, ~BLIP_X~) dropped, control characters and
 * comment terminators removed, cut at MAX_TEXT bytes. */
static void comment_text(const char *s, char *out, size_t cap) {
	size_t n = 0;
	out[n++] = '"';
	for (; *s && n + 5 < cap; s++) {
		const char *close = *s == '~' ? strchr(s + 1, '~') : NULL;
		if (close && !memchr(s + 1, ' ', (size_t)(close - s - 1))) {
			s = close;
			continue;
		}
		if ((uint8_t)*s < 0x20 || (*s == '*' && s[1] == '/')) {
			continue;
		}
		out[n++] = *s;
	}
	if (*s) {
		out[n++] = '.';
		out[n++] = '.';
	}
	out[n++] = '"';
	out[n] = 0;
}

// Text table dump: file, index, label hash (hex), label name, text
int names_load_text_tsv(const char *path) {
	FILE *f = fopen(path, "r");
	if (!f) {
		perror(path);
		return -1;
	}
	char line[8192];
	char *fld[6];
	char text[MAX_TEXT + 8];
	int n = 0;
	while (fgets(line, sizeof(line), f)) {
		chomp(line);
		if (split_tabs(line, fld, 6) < 5 || !isxdigit((uint8_t)fld[2][0]) || !fld[4][0]) {
			continue;
		}
		comment_text(fld[4], text, sizeof(text));
		map_put(&g_text_labels, (uint32_t)strtoul(fld[2], NULL, 16), text);
		n++;
	}
	fclose(f);
	return n;
}

const char *hash_name(uint32_t h) { return map_get(g_hash_names, h); }

static const char *name_or_text(uint32_t h) {
	const char *n = map_get(g_hash_names, h);
	return n ? n : map_get(g_text_labels, h);
}

/* script_context.tsv (tools/script_context.py): script offset, hex hash, context. Load after the
 * other name sources: each entry is stored with the hash's name or text in front of the context. */
int names_load_script_context(const char *path) {
	FILE *f = fopen(path, "r");
	if (!f) {
		perror(path);
		return -1;
	}
	char line[1024];
	char *fld[4];
	char text[MAX_NAME + 1024];
	int n = 0;
	while (fgets(line, sizeof(line), f)) {
		chomp(line);
		if (strncmp(line, "0x", 2) || split_tabs(line, fld, 4) < 3 || !isxdigit((uint8_t)fld[1][0])) {
			continue;
		}
		uint64_t script = strtoull(fld[0], NULL, 16);
		uint32_t h = (uint32_t)strtoul(fld[1], NULL, 16);
		const char *base = name_or_text(h);
		snprintf(text, sizeof(text), "%s%s%s", base ? base : "", base ? "; " : "", fld[2]);
		map_put(&g_script_context, script << 32 | h, text);
		n++;
	}
	fclose(f);
	return n;
}

void names_set_script(uint32_t file_off) { g_current_script = file_off; }

const char *hash_label(uint32_t h) {
	const char *c = map_get(g_script_context, (uint64_t)g_current_script << 32 | h);
	return c ? c : name_or_text(h);
}

const char *native_name(uint32_t rva) { return map_get(g_native_names, rva); }

/* A GTA-style native name: upper case, digits, underscores; a leading `_` marks a name that is
 * not a known real one. */
static int is_native_ident(const char *s) {
	if (s[0] == '_') {
		s++;
	}
	if (!isupper((uint8_t)s[0])) {
		return 0;
	}
	for (; *s; s++) {
		if (!isupper((uint8_t)*s) && !isdigit((uint8_t)*s) && *s != '_') {
			return 0;
		}
	}
	return 1;
}

// natives_catalog.tsv: rva, argc/retc, calls, scripts, name, status, notes
int names_load_natives_catalog(const char *path) {
	FILE *f = fopen(path, "r");
	if (!f) {
		perror(path);
		return -1;
	}
	char line[4096];
	char *fld[8];
	int n = 0;
	while (fgets(line, sizeof(line), f)) {
		chomp(line);
		int nf;
		if (strncmp(line, "0x", 2) || (nf = split_tabs(line, fld, 8)) < 5 || !is_native_ident(fld[4])) {
			continue;
		}
		map_put(&g_native_names, (uint32_t)strtoul(fld[0], NULL, 16), fld[4]);
		n++;
	}
	fclose(f);
	return n;
}

// natives.md tables before the appendix: "| 0xRVA | a/r | calls | NAME... |"
int names_load_natives_md(const char *path) {
	FILE *f = fopen(path, "r");
	if (!f) {
		perror(path);
		return -1;
	}
	char line[4096];
	int n = 0;
	while (fgets(line, sizeof(line), f)) {
		if (!strncmp(line, "## Appendix", 11)) {
			break;
		}
		if (strncmp(line, "| 0x", 4)) {
			continue;
		}
		char *cols[6] = {0};
		int nc = 0;
		for (char *p = strchr(line, '|'); p && nc < 6; p = strchr(p + 1, '|')) {
			cols[nc++] = p + 1;
		}
		if (nc < 5) {
			continue;
		}
		char name[MAX_NAME];
		int k = 0;
		const char *s = cols[3];
		while (*s == ' ') {
			s++;
		}
		while (k < MAX_NAME - 1 && (isupper((uint8_t)*s) || isdigit((uint8_t)*s) || *s == '_' || *s == 'x')) {
			name[k++] = *s++;
		}
		name[k] = 0;
		/* a name cut short by a placeholder ("SET_ENTITY_<flag A>") is not a name; the catalog's is used */
		if (k < 3 || name[k - 1] == '_' || !is_native_ident(name)) {
			continue;
		}
		map_put(&g_native_names, (uint32_t)strtoul(cols[0] + 1, NULL, 16), name);
		n++;
	}
	fclose(f);
	return n;
}

// engine_methods.tsv: type, method, argc, retc, ret_type, name_hash (from the exe registration code)
int names_load_engine_methods(const char *path) {
	FILE *f = fopen(path, "r");
	if (!f) {
		perror(path);
		return -1;
	}
	char line[256];
	int n = 0;
	while (fgets(line, sizeof(line), f)) {
		unsigned type, method, ret_type, name_hash;
		long long argc, retc;
		if (sscanf(line, "%u %u %lld %lld %x %x", &type, &method, &argc, &retc, &ret_type, &name_hash) != 6) {
			continue;
		}
		if (argc < 0 || argc > MAX_ENGINE_METHODS || retc < 0 || retc > MAX_ENGINE_METHODS) {
			continue; // registered without constant counts (aliases); left to stack inference
		}
		if (type >= MAX_ENGINE_TYPES || method >= MAX_ENGINE_METHODS) {
			continue;
		}
		EngineMethod *m = &g_engine[type][method];
		m->argc = (int)argc;
		m->retc = (int)retc;
		m->ret_type = ret_type;
		m->name_hash = name_hash;
		m->valid = 1;
		n++;
	}
	fclose(f);
	return n;
}

int engine_method(int type, int method, int *argc, int *retc, uint32_t *ret_type, uint32_t *name_hash) {
	if (type < 0 || type >= MAX_ENGINE_TYPES || method < 0 || method >= MAX_ENGINE_METHODS) {
		return -1;
	}
	const EngineMethod *m = &g_engine[type][method];
	if (!m->valid) {
		return -1;
	}
	*argc = m->argc;
	*retc = m->retc;
	*ret_type = m->ret_type;
	*name_hash = m->name_hash;
	return 0;
}

// engine_types.tsv: type, parent, own method count, name hash
int names_load_engine_types(const char *path) {
	FILE *f = fopen(path, "r");
	if (!f) {
		perror(path);
		return -1;
	}
	char line[256];
	int n = 0;
	while (fgets(line, sizeof(line), f)) {
		int type, parent, own;
		unsigned name_hash;
		if (sscanf(line, "%d %d %d %x", &type, &parent, &own, &name_hash) != 4) {
			continue;
		}
		if (type < 0 || type >= MAX_ENGINE_TYPES || parent >= MAX_ENGINE_TYPES) {
			continue;
		}
		g_engine_types[type] = (EngineType){parent, own, 1, name_hash};
		n++;
	}
	fclose(f);
	return n;
}

static int vtable_size(int type, int depth) {
	if (type < 0 || type >= MAX_ENGINE_TYPES || !g_engine_types[type].valid || depth > MAX_ENGINE_TYPES) {
		return 0;
	}
	return vtable_size(g_engine_types[type].parent, depth + 1) + g_engine_types[type].own;
}

// Virtual slot of an engine type: the parent's slots come first, then the type's own methods.
int engine_vmethod(int type, int slot, int *owner, int *method) {
	for (int depth = 0; depth < MAX_ENGINE_TYPES; depth++) {
		if (type < 0 || type >= MAX_ENGINE_TYPES || !g_engine_types[type].valid) {
			return -1;
		}
		int inherited = vtable_size(g_engine_types[type].parent, 0);
		if (slot >= inherited) {
			*owner = type;
			*method = slot - inherited;
			return *method < g_engine_types[type].own ? 0 : -1;
		}
		type = g_engine_types[type].parent;
	}
	return -1;
}

uint32_t engine_type_hash(int type) {
	return type >= 0 && type < MAX_ENGINE_TYPES ? g_engine_types[type].name_hash : 0;
}

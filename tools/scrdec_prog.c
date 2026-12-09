// scrdec: script programs, instruction decoding, functions, pages and classes.
#include <dirent.h>
#include <stdlib.h>
#include <string.h>

#include "scrdec.h"

#define HDR_SALT_HASH 0x10
#define HDR_TYPE 0x18
#define HDR_MAGIC 0x1C
#define HDR_CLASS_COUNT 0x2C
#define HDR_CLASS_TABLE 0x30
#define HDR_CODE 0xE8
#define HDR_DATA_BLOCK 0xF0
#define HDR_CODE_SIZE 0xF8
#define HDR_PAGE_COUNT 0x144
#define HDR_PAGE_TABLE 0x148
#define HDR_MIN_SIZE 0x160

#define REC_OWN_ID 0x1C
#define REC_METHODS 0x58
#define REC_SIZE 0x70
#define REC_METHOD_COUNT 0x7E
#define REC_IFACES 0x60
#define REC_IFACE_COUNT 0x80

#define FUNC_CACHE_BITS 20
#define FUNC_CACHE_SIZE (1u << FUNC_CACHE_BITS)

struct vm_cfg g_cfg;
Program g_progs[MAX_PROGRAMS];
int g_nprogs;

uint16_t rd16(const uint8_t *b) { return (uint16_t)(b[0] | b[1] << 8); }
uint32_t rd32(const uint8_t *b) { return rd16(b) | (uint32_t)rd16(b + 2) << 16; }
uint64_t rd64(const uint8_t *b) { return rd32(b) | (uint64_t)rd32(b + 4) << 32; }

// File offset of a header pointer, or 0 when it does not point into the file.
uint64_t file_ptr(const Program *p, uint64_t v, uint64_t need) {
	if (v < PAGE_BASE) {
		return 0;
	}
	v -= PAGE_BASE;
	return v + need <= p->size ? v : 0;
}

static uint8_t *read_file(const char *path, size_t *size) {
	FILE *f = fopen(path, "rb");
	if (!f) {
		return NULL;
	}
	fseek(f, 0, SEEK_END);
	long n = ftell(f);
	fseek(f, 0, SEEK_SET);
	uint8_t *d = n > 0 ? malloc((size_t)n) : NULL;
	if (!d || fread(d, 1, (size_t)n, f) != (size_t)n) {
		free(d);
		fclose(f);
		return NULL;
	}
	fclose(f);
	*size = (size_t)n;
	return d;
}

static int parse_pages(Program *p) {
	uint32_t n = rd32(p->data + HDR_PAGE_COUNT);
	uint64_t off = file_ptr(p, rd64(p->data + HDR_PAGE_TABLE), (uint64_t)n * PAGE_ENTRY_SIZE);
	if (n > 64 || (n && !off)) {
		return -1;
	}
	p->npages = n;
	p->pages = calloc(n ? n : 1, sizeof(Page));
	for (uint32_t i = 0; i < n; i++) {
		const uint8_t *e = p->data + off + (uint64_t)i * PAGE_ENTRY_SIZE;
		p->pages[i].name_hash = rd32(e + 8);
		p->pages[i].static_off = rd32(e + 12);
		p->pages[i].first_id = rd32(e + 16);
		p->pages[i].end_id = rd32(e + 20);
		p->pages[i].prog = -1;
	}
	return 0;
}

static int load_one(const char *dir, const char *fname) {
	if (g_nprogs >= MAX_PROGRAMS) {
		return -1;
	}
	char path[1024];
	snprintf(path, sizeof(path), "%s/%s", dir, fname);
	Program *p = &g_progs[g_nprogs];
	memset(p, 0, sizeof(*p));
	p->file_off = (uint32_t)strtoul(fname, NULL, 16);
	p->data = read_file(path, &p->size);
	if (!p->data || p->size < HDR_MIN_SIZE) {
		fprintf(stderr, "%s: unreadable or too small\n", path);
		return -1;
	}
	if (rd32(p->data + HDR_TYPE) != g_cfg.script_type || memcmp(p->data + HDR_MAGIC, g_cfg.script_magic, 8)) {
		fprintf(stderr, "%s: not a script resource\n", path);
		return -1;
	}
	p->code_size = rd32(p->data + HDR_CODE_SIZE);
	uint64_t code = file_ptr(p, rd64(p->data + HDR_CODE), p->code_size);
	if (!code) {
		fprintf(stderr, "%s: code block out of range\n", path);
		return -1;
	}
	p->code = p->data + code;
	p->data_block = file_ptr(p, rd64(p->data + HDR_DATA_BLOCK), 0);
	p->name_hash = rd32(p->data + HDR_SALT_HASH);
	p->nclasses = rd32(p->data + HDR_CLASS_COUNT);
	p->class_table = file_ptr(p, rd64(p->data + HDR_CLASS_TABLE), (uint64_t)p->nclasses * CLASS_RECORD_SIZE);
	if (!p->class_table) {
		p->nclasses = 0;
	}
	if (parse_pages(p) != 0) {
		fprintf(stderr, "%s: bad page table\n", path);
		return -1;
	}
	g_nprogs++;
	return 0;
}

static int by_offset(const void *a, const void *b) {
	uint32_t x = ((const Program *)a)->file_off, y = ((const Program *)b)->file_off;
	return (x > y) - (x < y);
}

int prog_load_all(const char *dir) {
	DIR *d = opendir(dir);
	if (!d) {
		perror(dir);
		return -1;
	}
	struct dirent *de;
	while ((de = readdir(d))) {
		size_t n = strlen(de->d_name);
		if (n < 5 || strcmp(de->d_name + n - 4, ".bin") || strncmp(de->d_name, "0x", 2)) {
			continue;
		}
		load_one(dir, de->d_name);
	}
	closedir(d);
	qsort(g_progs, (size_t)g_nprogs, sizeof(Program), by_offset);
	for (int i = 0; i < g_nprogs; i++) {
		for (uint32_t k = 1; k < g_progs[i].npages; k++) {
			g_progs[i].pages[k].prog = prog_by_hash(g_progs[i].pages[k].name_hash);
		}
		g_progs[i].pages[0].prog = i;
	}
	return g_nprogs;
}

int prog_by_hash(uint32_t name_hash) {
	for (int i = 0; i < g_nprogs; i++) {
		if (g_progs[i].name_hash == name_hash) {
			return i;
		}
	}
	return -1;
}

int prog_by_offset(uint32_t file_off) {
	for (int i = 0; i < g_nprogs; i++) {
		if (g_progs[i].file_off == file_off) {
			return i;
		}
	}
	return -1;
}

const char *prog_ident(int prog) {
	return prog >= 0 && prog < g_nprogs ? g_progs[prog].ident : "unknown_script";
}

int decode_at(const Program *p, uint32_t pos, Insn *out) {
	if ((uint64_t)pos + 2 > p->code_size) {
		return -1;
	}
	uint16_t word = (uint16_t)(p->code[pos] | p->code[pos + 1] << 8);
	int idx = vm_index(&g_cfg, word);
	if (idx >= (int)g_cfg.cases || g_cfg.lens[idx] < 0) {
		return -1;
	}
	int n = g_cfg.lens[idx];
	if ((uint64_t)pos + 2 + n > p->code_size) {
		return -1;
	}
	out->pos = pos;
	out->op = (uint16_t)idx;
	out->len = (uint8_t)n;
	memset(out->o, 0, sizeof(out->o));
	for (int i = 0; i < n; i++) {
		out->o[i] = vm_decode_byte(&g_cfg, p->code[pos + 2 + i], i);
	}
	return 2 + n;
}

// Decodes the whole code block; returns the instruction count or -1 on a decode error.
int decode_all(const Program *p, Insn **out) {
	size_t cap = p->code_size / 2 + 16, n = 0;
	Insn *v = malloc(cap * sizeof(Insn));
	if (!v) {
		return -1;
	}
	uint32_t pos = 0;
	while (pos < p->code_size) {
		int len = decode_at(p, pos, &v[n]);
		if (len < 0) {
			free(v);
			return -1;
		}
		pos += (uint32_t)len;
		n++;
	}
	*out = v;
	return (int)n;
}

int is_enter(int op) { return op == OP_ENTER || op == OP_ENTER_WIDE || op == OP_ENTER_ALIGNED; }

int enter_nargs(const Insn *in) {
	return in->op == OP_ENTER_ALIGNED ? in->o[0] : in->o[0] >> 4;
}

int enter_nlocals(const Insn *in) {
	return in->op == OP_ENTER_ALIGNED ? rd16(in->o + 1) : in->o[0] & 0xF;
}

int insn_is_jump(int op) { return op == OP_JMP32 || op == OP_JMP8 || (op >= 159 && op <= 196); }

int insn_is_cond_jump(int op) { return op >= 159 && op <= 196; }

// Jump target = instruction address + 2 + rel (rel8 or rel32 by operand length).
uint32_t jump_target(const Insn *in) {
	int32_t rel = in->len == 1 ? (int8_t)in->o[0] : (int32_t)rd32(in->o);
	return (uint32_t)((int64_t)in->pos + 2 + rel);
}

// Op 158: u32 count, u32 table offset in the +0xF0 block; target = insn + 2 + table[i].
int switch_targets(const Program *p, const Insn *in, uint32_t *targets, int max) {
	uint32_t count = rd32(in->o), toff = rd32(in->o + 4);
	if (!p->data_block || count > (uint32_t)max || p->data_block + toff + 4ull * count > p->size) {
		return -1;
	}
	for (uint32_t i = 0; i < count; i++) {
		int32_t rel = (int32_t)rd32(p->data + p->data_block + toff + 4 * i);
		targets[i] = (uint32_t)((int64_t)in->pos + 2 + rel);
	}
	return (int)count;
}

// ---- function signatures (argument slots and return slots), cached per (program, offset)

typedef struct {
	uint64_t key;
	int nargs, nret, valid;
} FuncSig;

static FuncSig *g_func_cache;

// Arguments from the enter op (0 for functions without one); returns from the first return op
// (every return of a function has the same count).
static int scan_function(const Program *p, uint32_t off, int *nargs, int *nret) {
	Insn in;
	int len = decode_at(p, off, &in);
	if (len < 0) {
		return -1;
	}
	*nargs = is_enter(in.op) ? enter_nargs(&in) : 0;
	*nret = 0;
	uint32_t pos = off;
	while (pos < p->code_size && (len = decode_at(p, pos, &in)) > 0) {
		if (pos != off && is_enter(in.op)) {
			break;
		}
		if (in.op == OP_RETURN || in.op == OP_RETURN_VALUE || in.op == OP_RETURN_MULTI) {
			*nret = in.op == OP_RETURN ? 0 : in.op == OP_RETURN_VALUE ? 1 : in.o[0];
			return 0;
		}
		pos += (uint32_t)len;
	}
	return 0;
}

int func_returns(int prog, uint32_t off, int *nargs, int *nret) {
	if (prog < 0 || prog >= g_nprogs) {
		return -1;
	}
	if (!g_func_cache) {
		g_func_cache = calloc(FUNC_CACHE_SIZE, sizeof(FuncSig));
	}
	uint64_t key = ((uint64_t)prog << 32 | off) + 1;
	uint32_t h = (uint32_t)((key * 0x9E3779B97F4A7C15ull) >> (64 - FUNC_CACHE_BITS));
	for (uint32_t probe = 0; probe < FUNC_CACHE_SIZE; probe++, h = (h + 1) & (FUNC_CACHE_SIZE - 1)) {
		FuncSig *s = &g_func_cache[h];
		if (s->key == key) {
			*nargs = s->nargs;
			*nret = s->nret;
			return s->valid ? 0 : -1;
		}
		if (s->key) {
			continue;
		}
		s->key = key;
		s->valid = scan_function(&g_progs[prog], off, &s->nargs, &s->nret) == 0;
		*nargs = s->nargs;
		*nret = s->nret;
		return s->valid ? 0 : -1;
	}
	return scan_function(&g_progs[prog], off, nargs, nret);
}

// ---- classes

// Page holding a class/function ID, 0 for the program's own classes, -1 for engine/unknown IDs.
int page_of_id(const Program *p, uint32_t id) {
	if (id & 0x80000000u) {
		return -1;
	}
	if (p->npages < 2 || id < p->pages[1].first_id) {
		return id < p->nclasses ? 0 : -1;
	}
	for (uint32_t i = 1; i < p->npages; i++) {
		if (id >= p->pages[i].first_id && id < p->pages[i].end_id) {
			return (int)i;
		}
	}
	return -1;
}

int class_lookup(int prog, uint32_t id, int *out_prog, uint64_t *rec_off) {
	const Program *p = &g_progs[prog];
	int page = page_of_id(p, id);
	if (page < 0) {
		return -1;
	}
	int tp = page == 0 ? prog : p->pages[page].prog;
	uint32_t index = page == 0 ? id : id - p->pages[page].first_id;
	if (tp < 0 || index >= g_progs[tp].nclasses) {
		return -1;
	}
	*out_prog = tp;
	*rec_off = g_progs[tp].class_table + (uint64_t)index * CLASS_RECORD_SIZE;
	return 0;
}

int class_size(int prog, uint32_t id) {
	int tp;
	uint64_t rec;
	if (class_lookup(prog, id, &tp, &rec) != 0) {
		return -1;
	}
	return rd16(g_progs[tp].data + rec + REC_SIZE);
}

// Method-table entry `slot` of class `id` (as seen from `prog`); *tprog = program owning the class.
int class_method_target(int prog, uint32_t id, int slot, uint64_t *target, int *tprog) {
	uint64_t rec;
	if (class_lookup(prog, id, tprog, &rec) != 0) {
		return -1;
	}
	const Program *cp = &g_progs[*tprog];
	int count = rd16(cp->data + rec + REC_METHOD_COUNT);
	uint64_t table = file_ptr(cp, rd64(cp->data + rec + REC_METHODS), 8ull * (uint64_t)count);
	if (!table || slot < 0 || slot >= count) {
		return -1;
	}
	*target = rd64(cp->data + table + 8ull * (uint64_t)slot);
	return 0;
}

// ---- function starts that have no enter op: direct-call, function-reference and method-table targets

static uint8_t *g_starts[MAX_PROGRAMS];

static void mark_start(int prog, uint32_t off) {
	if (prog < 0 || prog >= g_nprogs || off >= g_progs[prog].code_size) {
		return;
	}
	if (!g_starts[prog]) {
		g_starts[prog] = calloc(g_progs[prog].code_size / 8 + 1, 1);
	}
	g_starts[prog][off / 8] |= (uint8_t)(1u << (off % 8));
}

int is_func_start(int prog, uint32_t pos) {
	return prog >= 0 && prog < g_nprogs && g_starts[prog] && pos < g_progs[prog].code_size &&
	       (g_starts[prog][pos / 8] >> (pos % 8) & 1);
}

static int page_prog(int prog, int page) {
	const Program *p = &g_progs[prog];
	return page == 0 ? prog : (page < (int)p->npages ? p->pages[page].prog : -1);
}

static void mark_code_refs(int prog) {
	const Program *p = &g_progs[prog];
	Insn in;
	uint32_t pos = 0;
	int len;
	while (pos < p->code_size && (len = decode_at(p, pos, &in)) > 0) {
		if (in.op == OP_CALL_PTR32 || in.op == 126) {
			mark_start(page_prog(prog, in.o[0]), rd32(in.o + 1));
		} else if (in.op == OP_CALL_PTR16) {
			mark_start(page_prog(prog, in.o[0]), rd16(in.o + 1));
		}
		pos += (uint32_t)len;
	}
}

static void mark_method_tables(int prog) {
	const Program *p = &g_progs[prog];
	for (uint32_t c = 0; c < p->nclasses; c++) {
		uint64_t rec = p->class_table + (uint64_t)c * CLASS_RECORD_SIZE;
		int count = rd16(p->data + rec + REC_METHOD_COUNT);
		uint64_t table = file_ptr(p, rd64(p->data + rec + REC_METHODS), 8ull * (uint64_t)count);
		for (int k = 0; table && k < count; k++) {
			uint64_t t = rd64(p->data + table + 8ull * (uint64_t)k);
			int page = (int)(t >> 32 & 0xFF);
			if (t && page != 0xFF) {
				mark_start(page_prog(prog, page), (uint32_t)t);
			}
		}
	}
}

void collect_function_starts(void) {
	for (int i = 0; i < g_nprogs; i++) {
		mark_code_refs(i);
		mark_method_tables(i);
	}
}

// Calls fn(owner program hash, interface record index, slot, target class program, target) for
// every interface slot implemented by every class (pairs {interface id, base slot} at +0x60).
void for_each_interface_slot(void (*fn)(uint32_t, uint32_t, int, int, uint64_t)) {
	for (int prog = 0; prog < g_nprogs; prog++) {
		const Program *p = &g_progs[prog];
		for (uint32_t c = 0; c < p->nclasses; c++) {
			uint64_t rec = p->class_table + (uint64_t)c * CLASS_RECORD_SIZE;
			int nmeth = rd16(p->data + rec + REC_METHOD_COUNT);
			int npairs = rd16(p->data + rec + REC_IFACE_COUNT);
			uint64_t table = file_ptr(p, rd64(p->data + rec + REC_METHODS), 8ull * (uint64_t)nmeth);
			uint64_t pairs = file_ptr(p, rd64(p->data + rec + REC_IFACES), 8ull * (uint64_t)npairs);
			for (int k = 0; table && pairs && k < npairs; k++) {
				uint32_t iface = rd32(p->data + pairs + 8ull * (uint64_t)k);
				int base = (int)rd32(p->data + pairs + 8ull * (uint64_t)k + 4);
				int page = page_of_id(p, iface);
				if (page < 0) {
					continue;
				}
				uint32_t owner = page == 0 ? p->name_hash : p->pages[page].name_hash;
				uint32_t rel = page == 0 ? iface : iface - p->pages[page].first_id;
				for (int slot = 0; base + slot < nmeth; slot++) {
					uint64_t t = rd64(p->data + table + 8ull * (uint64_t)(base + slot));
					fn(owner, rel, slot, prog, t);
				}
			}
		}
	}
}

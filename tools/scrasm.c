// scrasm: assemble scrasm text (written by scrasm_dis) into a script resource file. Blocks are
// laid out again from their contents, so code and data may grow. Format: SCRASM.md.
//
// usage: scrasm [-n natives_map.tsv] [-M] <vm.cfg> <in.sasm> <out.bin>
//   -n  rewrite native-call RVAs (opcode 139) through the map (column 1 -> column 3,
//       e.g. natives_ps5_map.tsv: Xbox RVA -> PS5 handler)
//   -M  write the vm.cfg script_magic to header +0x1C
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "scrasm_asm.h"

#define LABEL_HASH_BITS 21
#define LABEL_HASH_SIZE (1u << LABEL_HASH_BITS)
#define U16_MAX 0xFFFFu
#define MAX_ZERO_RUN 0x40000000ull
#define MAX_ALIGN 16

struct vm_cfg g_cfg;

int asm_fail(const Asm *a, const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	fprintf(stderr, "%s:%d: ", a->path, a->line);
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
	va_end(ap);
	return -1;
}

void *asm_grow(void *p, int *cap, int need, size_t elem) {
	if (need <= *cap) {
		return p;
	}
	*cap = *cap ? *cap * 2 : 1024;
	while (*cap < need) {
		*cap *= 2;
	}
	void *q = realloc(p, (size_t)*cap * elem);
	if (!q) {
		fprintf(stderr, "scrasm: out of memory\n");
		exit(1);
	}
	return q;
}

// ---- labels

static uint32_t hash_name(const char *s) {
	uint32_t h = 2166136261u;
	for (; *s; s++) {
		h = (h ^ (uint8_t)*s) * 16777619u;
	}
	return h & (LABEL_HASH_SIZE - 1);
}

static int label_index(Asm *a, const char *name) {
	uint32_t h = hash_name(name);
	for (; a->label_hash[h] >= 0; h = (h + 1) & (LABEL_HASH_SIZE - 1)) {
		if (!strcmp(a->labels[a->label_hash[h]].name, name)) {
			return a->label_hash[h];
		}
	}
	if (a->nlabels >= (int)(LABEL_HASH_SIZE / 2)) {
		fprintf(stderr, "scrasm: too many labels\n");
		exit(1);
	}
	a->labels = asm_grow(a->labels, &a->cap_labels, a->nlabels + 1, sizeof(Label));
	a->labels[a->nlabels] = (Label){strdup(name), -1, -1, -1, a->line};
	a->label_hash[h] = a->nlabels;
	return a->nlabels++;
}

static int define_label(Asm *a, const char *name, int kind, int block, int64_t pos) {
	int index = label_index(a, name); // may move a->labels
	Label *l = &a->labels[index];
	if (l->pos >= 0) {
		return asm_fail(a, "label %s is defined twice (first at line %d)", name, l->line);
	}
	*l = (Label){l->name, kind, block, pos, a->line};
	return 0;
}

static const char *KIND_NAMES[] = {"a data label", "a code label", "a block name"};

// Position of a defined label of the wanted kind (LBL_DATA also accepts block names).
int64_t asm_label_pos(Asm *a, int label, int want_kind, int line) {
	Label *l = &a->labels[label];
	a->line = line;
	if (l->pos < 0) {
		return asm_fail(a, "label %s is not defined", l->name);
	}
	if (l->kind != want_kind && !(want_kind == LBL_DATA && l->kind == LBL_BLOCK)) {
		return asm_fail(a, "%s must be %s", l->name, KIND_NAMES[want_kind]);
	}
	return l->pos;
}

static int is_label_name(const char *t) {
	return (t[0] >= 'A' && t[0] <= 'Z') || (t[0] >= 'a' && t[0] <= 'z') || t[0] == '_';
}

// ---- tokens

static int parse_u64(const char *t, uint64_t max, uint64_t *v) {
	char *end;
	if (!t || !*t || *t == '-') {
		return -1;
	}
	unsigned long long x = strtoull(t, &end, 0);
	if (*end || x > max) {
		return -1;
	}
	*v = x;
	return 0;
}

static int parse_hex_byte(const char *t, uint8_t *v) {
	char hex[8];
	uint64_t x;
	if (strlen(t) > 2 || snprintf(hex, sizeof(hex), "0x%s", t) < 0 || parse_u64(hex, 0xFF, &x) != 0) {
		return -1;
	}
	*v = (uint8_t)x;
	return 0;
}

static int split(char *line, char ***tok, int *cap) {
	char *semi = strchr(line, ';');
	if (semi) {
		*semi = 0;
	}
	int n = 0;
	for (char *t = strtok(line, " \t\r\n,[]"); t; t = strtok(NULL, " \t\r\n,[]")) {
		*tok = asm_grow(*tok, cap, n + 1, sizeof(char *));
		(*tok)[n++] = t;
	}
	return n;
}

// ---- data blocks

static AsmBlock *cur_block(Asm *a) { return &a->blocks[a->cur]; }

static void append_bytes(AsmBlock *b, const uint8_t *p, uint64_t n) {
	if (b->size + n > b->cap) {
		b->cap = (b->size + n) * 2;
		b->bytes = realloc(b->bytes, b->cap);
		if (!b->bytes) {
			fprintf(stderr, "scrasm: out of memory\n");
			exit(1);
		}
	}
	if (p) {
		memcpy(b->bytes + b->size, p, n);
	} else {
		memset(b->bytes + b->size, 0, n);
	}
	b->size += n;
}

static int add_data_fix(Asm *a, int kind, const char *label, uint32_t rec, int width) {
	AsmBlock *b = cur_block(a);
	if (!label || !is_label_name(label)) {
		return asm_fail(a, "expected a label");
	}
	b->fixes = asm_grow(b->fixes, &b->cap_fixes, b->nfixes + 1, sizeof(DataFix));
	b->fixes[b->nfixes++] = (DataFix){b->size, kind, label_index(a, label), rec, a->line};
	append_bytes(b, NULL, (uint64_t)width);
	return 0;
}

static int parse_block_line(Asm *a, char **tok, int n) {
	AsmBlock *b = cur_block(a);
	uint64_t v;
	const char *d = tok[0];
	if (!strcmp(d, "data")) {
		for (int i = 1; i < n; i++) {
			uint8_t byte;
			if (parse_hex_byte(tok[i], &byte) != 0) {
				return asm_fail(a, "bad data byte '%s'", tok[i]);
			}
			append_bytes(b, &byte, 1);
		}
		return n > 1 ? 0 : asm_fail(a, "'data' needs bytes");
	}
	if (!strcmp(d, "zero")) {
		if (n != 2 || parse_u64(tok[1], MAX_ZERO_RUN, &v) != 0) {
			return asm_fail(a, "expected 'zero <count>'");
		}
		append_bytes(b, NULL, v);
		return 0;
	}
	if (!strcmp(d, "ptr") && n == 2) return add_data_fix(a, DF_PTR, tok[1], 0, 8);
	if (!strcmp(d, "code32") && n == 2) return add_data_fix(a, DF_CODE32, tok[1], 0, 4);
	if (!strcmp(d, "size32") && n == 2) return add_data_fix(a, DF_SIZE32, tok[1], 0, 4);
	if (!strcmp(d, "count32") && n == 3) {
		if (parse_u64(tok[2], UINT32_MAX, &v) != 0 || v == 0) {
			return asm_fail(a, "expected 'count32 <block> <record size>'");
		}
		return add_data_fix(a, DF_COUNT32, tok[1], (uint32_t)v, 4);
	}
	if (!strcmp(d, "pagemap") && n == 1) {
		if (b->size || b->pagemap) {
			return asm_fail(a, "'pagemap' must be the only content of its block");
		}
		b->pagemap = 1;
		return 0;
	}
	if (n == 1 && d[strlen(d) - 1] == ':') {
		tok[0][strlen(d) - 1] = 0;
		return is_label_name(tok[0]) ? define_label(a, tok[0], LBL_DATA, a->cur, (int64_t)b->size)
		                             : asm_fail(a, "bad label name '%s'", tok[0]);
	}
	return asm_fail(a, "unknown data line '%s' (or wrong operand count)", d);
}

static int open_block(Asm *a, char **tok, int n, int is_code) {
	uint64_t pad, align;
	if (n != 6 || strcmp(tok[2], "pad") || strcmp(tok[4], "align") || !is_label_name(tok[1]) ||
	    parse_u64(tok[3], MAX_ALIGN - 1, &pad) != 0 || parse_u64(tok[5], MAX_ALIGN, &align) != 0 || align == 0 ||
	    (align & (align - 1)) || pad % align) {
		return asm_fail(a, "expected '%s <name> pad <0..15, a multiple of align> align <1|2|4|8|16>'",
		                is_code ? "code" : "block");
	}
	if (is_code && a->code >= 0) {
		return asm_fail(a, "only one code block is allowed");
	}
	a->blocks = asm_grow(a->blocks, &a->cap_blocks, a->nblocks + 1, sizeof(AsmBlock));
	AsmBlock *b = &a->blocks[a->nblocks];
	memset(b, 0, sizeof(*b));
	*b = (AsmBlock){.name = strdup(tok[1]), .is_code = is_code, .tail = a->tail_next, .line = a->line,
	                .pad = pad, .align = (int)align};
	a->tail_next = 0;
	a->cur = a->nblocks++;
	if (is_code) {
		a->code = a->cur;
	}
	return define_label(a, tok[1], LBL_BLOCK, a->cur, 0);
}

static int parse_fileend(Asm *a, char **tok, int n) {
	uint64_t v;
	if (n == 2 && !strcmp(tok[1], "pad64k")) {
		a->pad64k = 1;
	} else if (n == 3 && !strcmp(tok[1], "tail") && parse_u64(tok[2], MAX_ALIGN - 1, &v) == 0) {
		a->file_tail = v;
	} else {
		return asm_fail(a, "expected 'fileend pad64k' or 'fileend tail <0..15>'");
	}
	a->have_end = 1;
	return 0;
}

// ---- instructions

static int parse_label_field(Asm *a, const char *t, AsmInsn *in) {
	if (!t || !is_label_name(t)) {
		return asm_fail(a, "expected a label, got '%s'", t ? t : "(nothing)");
	}
	in->ref = label_index(a, t);
	return 0;
}

// Page byte then code offset (a label for page 0 = this script, a number for imported pages),
// then for kind F the flag bits.
static int parse_page_field(Asm *a, char **tok, int n, int *k, AsmInsn *in, char kind) {
	uint64_t page, off, flags = 0;
	int fields = kind == 'F' ? 3 : 2;
	uint64_t max_off = kind == 'p' ? U16_MAX : kind == 'F' ? ~SA_FUNC_REF_FLAGS : UINT32_MAX;
	if (*k + fields > n || parse_u64(tok[*k], 0xFF, &page) != 0) {
		return asm_fail(a, kind == 'F' ? "expected 'page, offset, flags'" : "expected 'page, offset'");
	}
	if (kind == 'F' && (parse_u64(tok[*k + 2], UINT32_MAX, &flags) != 0 || (flags & ~SA_FUNC_REF_FLAGS))) {
		return asm_fail(a, "bad flags '%s' (allowed bits 0x%x)", tok[*k + 2], SA_FUNC_REF_FLAGS);
	}
	in->o[0] = (uint8_t)page;
	in->flags = (uint32_t)flags;
	const char *t = tok[*k + 1];
	*k += fields;
	if (is_label_name(t)) {
		return page == 0 ? parse_label_field(a, t, in) : asm_fail(a, "a label needs page 0 (this script)");
	}
	if (parse_u64(t, max_off, &off) != 0) {
		return asm_fail(a, "bad code offset '%s'", t);
	}
	if (kind == 'p') {
		sa_wr16(in->o + 1, (uint16_t)off);
	} else {
		sa_wr32(in->o + 1, (uint32_t)off | in->flags);
	}
	return 0;
}

static int parse_table_field(Asm *a, char **tok, int n, int *k, AsmInsn *in) {
	uint64_t count, toff;
	if (*k + 2 > n || parse_u64(tok[*k], UINT32_MAX, &count) != 0 || parse_u64(tok[*k + 1], UINT32_MAX, &toff) != 0 ||
	    count != (uint64_t)(n - *k - 2)) {
		return asm_fail(a, "expected 'count, table_offset, [labels]' with count labels");
	}
	sa_wr32(in->o, (uint32_t)count);
	sa_wr32(in->o + 4, (uint32_t)toff);
	in->ntable = (uint32_t)count;
	in->table = malloc(sizeof(int) * (count ? count : 1));
	for (uint32_t i = 0; i < count; i++) {
		const char *t = tok[*k + 2 + i];
		if (!is_label_name(t)) {
			return asm_fail(a, "expected a label in the jump table, got '%s'", t);
		}
		in->table[i] = label_index(a, t);
	}
	*k = n;
	return 0;
}

static int parse_raw_field(Asm *a, char **tok, int n, int *k, AsmInsn *in, int at, int len) {
	if (n - *k < len - at) {
		return asm_fail(a, "expected %d operand bytes", len - at);
	}
	for (; at < len; at++, (*k)++) {
		if (parse_hex_byte(tok[*k], &in->o[at]) != 0) {
			return asm_fail(a, "bad operand byte '%s'", tok[*k]);
		}
	}
	return 0;
}

static int parse_operands(Asm *a, char **tok, int n, AsmInsn *in) {
	const char *layout = sa_op_layout(in->op);
	int len = g_cfg.lens[in->op], at = 0, k = 1;
	for (const char *c = layout; *c; c++) {
		uint64_t v;
		int width = *c - '0', rc = 0;
		switch (*c) {
		case '1': case '2': case '4': case '8':
			if (k >= n || parse_u64(tok[k], width == 8 ? UINT64_MAX : (1ull << (8 * width)) - 1, &v) != 0) {
				return asm_fail(a, "expected a %d-byte number, got '%s'", width, k < n ? tok[k] : "(nothing)");
			}
			for (int i = 0; i < width; i++) {
				in->o[at + i] = (uint8_t)(v >> (8 * i));
			}
			at += width;
			k++;
			break;
		case 'J': rc = parse_label_field(a, k < n ? tok[k] : NULL, in); k++; at += len; break;
		case 'P': case 'F': rc = parse_page_field(a, tok, n, &k, in, *c); at += 5; break;
		case 'p': rc = parse_page_field(a, tok, n, &k, in, *c); at += 3; break;
		case 'T': rc = parse_table_field(a, tok, n, &k, in); at += 8; break;
		default: rc = parse_raw_field(a, tok, n, &k, in, at, len); at = len; break;
		}
		if (rc != 0) {
			return -1;
		}
	}
	return k == n ? 0 : asm_fail(a, "%d extra operand(s) for %s", n - k, sa_op_name(in->op));
}

static int parse_insn(Asm *a, char **tok, int n) {
	int op = sa_op_lookup(tok[0]);
	if (op < 0 || g_cfg.lens[op] < 0) {
		return asm_fail(a, "unknown mnemonic '%s'", tok[0]);
	}
	a->ins = asm_grow(a->ins, &a->cap_ins, a->nins + 1, sizeof(AsmInsn));
	AsmInsn *in = &a->ins[a->nins];
	memset(in, 0, sizeof(*in));
	in->line = a->line;
	in->pos = a->pos;
	in->op = (uint16_t)op;
	in->ref = -1;
	if (parse_operands(a, tok, n, in) != 0) {
		return -1;
	}
	a->nins++;
	a->pos += 2u + (uint32_t)g_cfg.lens[op];
	return 0;
}

static int parse_code_line(Asm *a, char **tok, int n) {
	const char *d = tok[0];
	if (n == 1 && d[strlen(d) - 1] == ':') {
		tok[0][strlen(d) - 1] = 0;
		return is_label_name(tok[0]) ? define_label(a, tok[0], LBL_CODE, a->cur, a->pos)
		                             : asm_fail(a, "bad label name '%s'", tok[0]);
	}
	return parse_insn(a, tok, n);
}

static int parse_line(Asm *a, char **tok, int n) {
	const char *d = tok[0];
	if (a->have_end) {
		return asm_fail(a, "text after 'fileend'");
	}
	if (a->cur >= 0) {
		if (!strcmp(d, "end")) {
			a->cur = -1;
			return n == 1 ? 0 : asm_fail(a, "'end' takes no operands");
		}
		return cur_block(a)->is_code ? parse_code_line(a, tok, n) : parse_block_line(a, tok, n);
	}
	if (!strcmp(d, "format")) {
		return n == 2 && !strcmp(tok[1], "2") ? 0 : asm_fail(a, "unsupported format (this scrasm reads format 2)");
	}
	if (!strcmp(d, "block")) return open_block(a, tok, n, 0);
	if (!strcmp(d, "code")) return open_block(a, tok, n, 1);
	if (!strcmp(d, "fileend")) return parse_fileend(a, tok, n);
	if (!strcmp(d, "chunk") && n == 1) {
		a->tail_next = 1;
		return 0;
	}
	return asm_fail(a, "unknown directive '%s'", d);
}

static int parse_file(Asm *a, const char *path) {
	FILE *f = fopen(path, "r");
	if (!f) {
		perror(path);
		return -1;
	}
	char *line = NULL, **tok = NULL;
	size_t cap = 0;
	int tok_cap = 0, rc = 0;
	a->path = path;
	while (rc == 0 && getline(&line, &cap, f) >= 0) {
		a->line++;
		int n = split(line, &tok, &tok_cap);
		if (n > 0) {
			rc = parse_line(a, tok, n);
		}
	}
	free(line);
	free(tok);
	fclose(f);
	if (rc == 0 && (a->cur >= 0 || !a->have_end || a->code < 0 || a->nblocks < 2)) {
		rc = asm_fail(a, "incomplete text: needs blocks, one code block, each closed by 'end', and 'fileend'");
	}
	return rc;
}

static int cmp_native(const void *x, const void *y) {
	uint32_t p = ((const NativePair *)x)->from, q = ((const NativePair *)y)->from;
	return (p > q) - (p < q);
}

static int load_native_map(Asm *a, const char *path) {
	FILE *f = fopen(path, "r");
	if (!f) {
		perror(path);
		return -1;
	}
	char line[512];
	int cap = 0;
	while (fgets(line, sizeof(line), f)) {
		unsigned long long from, to;
		if (strncmp(line, "0x", 2) || sscanf(line, "%llx %*s %llx", &from, &to) != 2 || from > UINT32_MAX ||
		    to > UINT32_MAX) {
			continue; // header or malformed row
		}
		a->natives = asm_grow(a->natives, &cap, a->nnatives + 1, sizeof(NativePair));
		a->natives[a->nnatives++] = (NativePair){(uint32_t)from, (uint32_t)to};
	}
	fclose(f);
	qsort(a->natives, (size_t)a->nnatives, sizeof(NativePair), cmp_native);
	if (a->nnatives == 0) {
		fprintf(stderr, "%s: no native pairs read\n", path);
		return -1;
	}
	return 0;
}

// Native-call operands (opcode 139) through the map.
static int map_natives(Asm *a) {
	for (int i = 0; a->natives && i < a->nins; i++) {
		AsmInsn *in = &a->ins[i];
		if (in->op != SA_OP_NATIVE) {
			continue;
		}
		NativePair key = {sa_rd32(in->o), 0};
		NativePair *hit = bsearch(&key, a->natives, (size_t)a->nnatives, sizeof(NativePair), cmp_native);
		if (!hit) {
			a->line = in->line;
			return asm_fail(a, "native 0x%08x has no entry in the native map", key.from);
		}
		sa_wr32(in->o, hit->to);
	}
	return 0;
}

static int write_file(const Asm *a, const char *path) {
	FILE *f = fopen(path, "wb");
	if (!f) {
		perror(path);
		return -1;
	}
	size_t n = fwrite(a->out, 1, a->size, f);
	if (fclose(f) != 0 || n != a->size) {
		fprintf(stderr, "%s: write failed\n", path);
		return -1;
	}
	return 0;
}

int main(int argc, char **argv) {
	static Asm a;
	const char *native_map = NULL;
	int set_magic = 0, arg = 1;
	for (; arg < argc && argv[arg][0] == '-'; arg++) {
		if (!strcmp(argv[arg], "-n") && arg + 1 < argc) {
			native_map = argv[++arg];
		} else if (!strcmp(argv[arg], "-M")) {
			set_magic = 1;
		} else {
			break;
		}
	}
	if (argc - arg != 3) {
		fprintf(stderr, "usage: %s [-n natives_map.tsv] [-M] <vm.cfg> <in.sasm> <out.bin>\n", argv[0]);
		return 2;
	}
	if (vm_cfg_load(argv[arg], &g_cfg) != 0 || sa_ops_init(&g_cfg) != 0) {
		return 1;
	}
	a.cur = a.code = -1;
	a.label_hash = malloc(sizeof(int) * LABEL_HASH_SIZE);
	memset(a.label_hash, 0xFF, sizeof(int) * LABEL_HASH_SIZE);
	if ((native_map && load_native_map(&a, native_map) != 0) || parse_file(&a, argv[arg + 1]) != 0 ||
	    map_natives(&a) != 0 || asm_layout_and_write(&a) != 0) {
		return 1;
	}
	if (set_magic) {
		memcpy(a.out + SA_HDR_MAGIC, g_cfg.script_magic, sizeof(g_cfg.script_magic));
	}
	return write_file(&a, argv[arg + 2]) == 0 ? 0 : 1;
}

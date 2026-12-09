// scrasm: opcode names, operand layouts, encoding and small byte helpers.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "scrasm_ops.h"

#define CASES 530 // opcode_names.h is indexed by this build's opcode numbers
#include "opcode_names.h"

#define NAME_LEN 48

static char g_names[VM_MAX_CASES][NAME_LEN];
static char g_layouts[VM_MAX_CASES][SA_MAX_LAYOUT];
static int g_cases;
static uint16_t g_inv_scramble;
static uint8_t g_inv_mul;

// Operand layouts read from the handlers / scrdec (see scrasm_ops.h for the codes).
static const struct {
	int op;
	const char *layout;
} KNOWN_LAYOUTS[] = {
	{45, "1"}, {46, "4"}, {47, "4"}, {48, "8"},
	{SA_OP_FUNC_REF, "F"}, {SA_OP_ENTER, "1"}, {SA_OP_CALL_PTR32, "P"}, {SA_OP_CALL_PTR16, "p"},
	{135, "141"}, {136, "121"}, {137, "111"}, {SA_OP_NATIVE, "411"}, {140, "22"},
	{SA_OP_JUMP_TABLE, "T"}, {SA_OP_ENTER_ALIGNED, "121"}, {399, "142"},
};

int sa_op_is_jump(int op) { return op == 156 || op == 157 || (op >= 159 && op <= 196); }

int sa_is_enter(int op) { return op == SA_OP_ENTER || op == SA_OP_ENTER_WIDE || op == SA_OP_ENTER_ALIGNED; }

static int layout_size(const char *layout, int len) {
	int n = 0;
	for (const char *c = layout; *c; c++) {
		switch (*c) {
		case '1': case '2': case '4': case '8': n += *c - '0'; break;
		case 'J': n += len; break;
		case 'P': case 'F': n += 5; break;
		case 'p': n += 3; break;
		case 'T': n += 8; break;
		default: return -1;
		}
	}
	return n;
}

// Modular inverse of an odd number modulo 2^16 (Newton iteration doubles the correct bits).
static uint16_t inverse16(uint16_t x) {
	uint16_t inv = x;
	for (int i = 0; i < 4; i++) {
		inv = (uint16_t)(inv * (uint16_t)(2 - x * inv));
	}
	return inv;
}

static void init_names(void) {
	for (int op = 0; op < g_cases; op++) {
		const char *base = op < CASES ? OPCODE_NAMES[op] : NULL;
		if (op == SA_OP_JUMP_TABLE) {
			base = "jump_table"; // opcode_names.h says assert_index; scrdec decodes it as the table switch
		}
		if (base) {
			snprintf(g_names[op], NAME_LEN, "%s", base);
		} else {
			snprintf(g_names[op], NAME_LEN, "op%d", op);
		}
	}
	// Names shared by several opcodes get the opcode number appended.
	static char shared[VM_MAX_CASES];
	for (int a = 0; a < g_cases; a++) {
		for (int b = a + 1; b < g_cases; b++) {
			if (!strcmp(g_names[a], g_names[b])) {
				shared[a] = shared[b] = 1;
			}
		}
	}
	for (int op = 0; op < g_cases; op++) {
		if (!shared[op]) {
			continue;
		}
		size_t n = strlen(g_names[op]);
		snprintf(g_names[op] + n, NAME_LEN - n, ".%d", op);
	}
}

static void init_layouts(const struct vm_cfg *cfg) {
	for (int op = 0; op < g_cases; op++) {
		snprintf(g_layouts[op], SA_MAX_LAYOUT, "%s", sa_op_is_jump(op) ? "J" : "r");
	}
	for (size_t i = 0; i < sizeof(KNOWN_LAYOUTS) / sizeof(KNOWN_LAYOUTS[0]); i++) {
		snprintf(g_layouts[KNOWN_LAYOUTS[i].op], SA_MAX_LAYOUT, "%s", KNOWN_LAYOUTS[i].layout);
	}
	for (int op = 0; op < g_cases; op++) {
		int len = cfg->lens[op];
		if (!strcmp(g_layouts[op], "r") || len < 0) {
			continue;
		}
		int jump_ok = strcmp(g_layouts[op], "J") || len == 1 || len == 4;
		if (layout_size(g_layouts[op], len) != len || !jump_ok) {
			fprintf(stderr, "scrasm: opcode %d: layout %s does not fit %d operand bytes, using raw bytes\n",
			        op, g_layouts[op], len);
			snprintf(g_layouts[op], SA_MAX_LAYOUT, "r");
		}
	}
}

int sa_ops_init(const struct vm_cfg *cfg) {
	if (!(cfg->scramble & 1) || !(cfg->mul & 1)) {
		fprintf(stderr, "scrasm: scramble 0x%x and mul 0x%x must be odd to be invertible\n", cfg->scramble, cfg->mul);
		return -1;
	}
	g_cases = (int)cfg->cases;
	g_inv_scramble = inverse16((uint16_t)cfg->scramble);
	g_inv_mul = (uint8_t)inverse16((uint16_t)(cfg->mul & 0xFF));
	init_names();
	init_layouts(cfg);
	return 0;
}

const char *sa_op_name(int op) { return g_names[op]; }

const char *sa_op_layout(int op) { return g_layouts[op]; }

// Accepts the printed name, or "op<N>" for any opcode.
int sa_op_lookup(const char *name) {
	for (int op = 0; op < g_cases; op++) {
		if (!strcmp(g_names[op], name)) {
			return op;
		}
	}
	char *end;
	if (strncmp(name, "op", 2) || !name[2]) {
		return -1;
	}
	long op = strtol(name + 2, &end, 10);
	return *end || op < 0 || op >= g_cases ? -1 : (int)op;
}

uint16_t sa_encode_word(int op) { return (uint16_t)(op * g_inv_scramble); }

uint8_t sa_encode_byte(const struct vm_cfg *cfg, uint8_t plain, int i) {
	return (uint8_t)((uint8_t)(plain * g_inv_mul) ^ cfg->key[i]);
}

uint8_t *sa_read_file(const char *path, size_t *size) {
	FILE *f = fopen(path, "rb");
	if (!f) {
		perror(path);
		return NULL;
	}
	fseek(f, 0, SEEK_END);
	long n = ftell(f);
	fseek(f, 0, SEEK_SET);
	uint8_t *d = n > 0 ? malloc((size_t)n) : NULL;
	if (!d || fread(d, 1, (size_t)n, f) != (size_t)n) {
		fprintf(stderr, "%s: read failed\n", path);
		free(d);
		fclose(f);
		return NULL;
	}
	fclose(f);
	*size = (size_t)n;
	return d;
}

uint16_t sa_rd16(const uint8_t *b) { return (uint16_t)(b[0] | b[1] << 8); }
uint32_t sa_rd32(const uint8_t *b) { return sa_rd16(b) | (uint32_t)sa_rd16(b + 2) << 16; }
uint64_t sa_rd64(const uint8_t *b) { return sa_rd32(b) | (uint64_t)sa_rd32(b + 4) << 32; }

void sa_wr16(uint8_t *b, uint16_t v) {
	b[0] = (uint8_t)v;
	b[1] = (uint8_t)(v >> 8);
}

void sa_wr32(uint8_t *b, uint32_t v) {
	sa_wr16(b, (uint16_t)v);
	sa_wr16(b + 2, (uint16_t)(v >> 16));
}

void sa_wr64(uint8_t *b, uint64_t v) {
	sa_wr32(b, (uint32_t)v);
	sa_wr32(b + 4, (uint32_t)(v >> 32));
}

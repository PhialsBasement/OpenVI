// scrasm_dis: write a script resource as scrasm text: every data block with its typed values
// (pointers, code offsets, sizes, counts) and the code as labelled instructions. The text
// assembles back to the same bytes with scrasm. Format: SCRASM.md.
//
// usage: scrasm_dis <vm.cfg> <script.bin> <out.sasm>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "scrasm_dis.h"

struct vm_cfg g_cfg;

int sa_fail(const Script *s, const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	fprintf(stderr, "%s: ", s->path);
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
	va_end(ap);
	return -1;
}

// File offset of a pointer value with `need` bytes behind it, NO_OFFSET if outside the file.
uint64_t sa_file_ptr(const Script *s, uint64_t v, uint64_t need) {
	if (v < SA_PAGE_BASE || v - SA_PAGE_BASE > s->size || need > s->size - (v - SA_PAGE_BASE)) {
		return NO_OFFSET;
	}
	return v - SA_PAGE_BASE;
}

static int load_script(Script *s, const char *path) {
	memset(s, 0, sizeof(*s));
	s->path = path;
	s->d = sa_read_file(path, &s->size);
	if (!s->d) {
		return -1;
	}
	if (s->size < SA_HEADER_SIZE || sa_rd32(s->d + SA_HDR_TYPE) != g_cfg.script_type ||
	    memcmp(s->d + SA_HDR_MAGIC, g_cfg.script_magic, 8)) {
		return sa_fail(s, "not a script resource for this vm.cfg (type/magic)");
	}
	s->code_size = sa_rd32(s->d + SA_HDR_CODE_SIZE);
	s->code_at = sa_file_ptr(s, sa_rd64(s->d + SA_HDR_CODE), s->code_size);
	if (s->code_at == NO_OFFSET || s->code_at < SA_HEADER_SIZE) {
		return sa_fail(s, "code block 0x%llx size 0x%x is outside the file",
		               (unsigned long long)sa_rd64(s->d + SA_HDR_CODE), s->code_size);
	}
	s->code = s->d + s->code_at;
	s->data_block = sa_file_ptr(s, sa_rd64(s->d + SA_HDR_DATA_BLOCK), 0);
	return 0;
}

static int decode_code(Script *s) {
	s->ins = malloc(sizeof(Insn) * (s->code_size / 2 + 1));
	s->is_start = calloc(s->code_size + 1, 1);
	s->labeled = calloc(s->code_size + 1, 1);
	if (!s->ins || !s->is_start || !s->labeled) {
		return sa_fail(s, "out of memory");
	}
	uint32_t pos = 0;
	while (pos < s->code_size) {
		Insn *in = &s->ins[s->nins];
		if (pos + 2 > s->code_size) {
			return sa_fail(s, "truncated opcode at code 0x%x", pos);
		}
		int op = vm_index(&g_cfg, sa_rd16(s->code + pos));
		if (op >= (int)g_cfg.cases || g_cfg.lens[op] < 0 || pos + 2 + (uint32_t)g_cfg.lens[op] > s->code_size) {
			return sa_fail(s, "invalid or truncated instruction at code 0x%x (opcode %d)", pos, op);
		}
		in->pos = pos;
		in->op = (uint16_t)op;
		in->len = (uint8_t)g_cfg.lens[op];
		for (int i = 0; i < in->len; i++) {
			in->o[i] = vm_decode_byte(&g_cfg, s->code[pos + 2 + i], i);
		}
		s->is_start[pos] = 1;
		s->labeled[pos] = sa_is_enter(op);
		pos += 2u + in->len;
		s->nins++;
	}
	s->is_start[s->code_size] = 1;
	return 0;
}

// Marks a referenced code position as a label; it must be an instruction start (or the end).
int sa_code_label(Script *s, uint32_t target, uint64_t from) {
	if (target > s->code_size || !s->is_start[target]) {
		return sa_fail(s, "code reference at 0x%llx to 0x%x is not an instruction start", (unsigned long long)from,
		               target);
	}
	s->labeled[target] = 1;
	return 0;
}

// Code offset of a P / F / p operand.
static uint32_t code_ref(const Insn *in, char kind) {
	uint32_t v = kind == 'p' ? sa_rd16(in->o + 1) : sa_rd32(in->o + 1);
	return kind == 'F' ? v & ~SA_FUNC_REF_FLAGS : v;
}

static int64_t jump_target(const Insn *in) {
	int32_t rel = in->len == 1 ? (int8_t)in->o[0] : (int32_t)sa_rd32(in->o);
	return (int64_t)in->pos + 2 + rel;
}

static int in_code(const Script *s, uint64_t off) { return off >= s->code_at && off < s->code_at + s->code_size; }

// File offset of entry i of a jump table instruction, NO_OFFSET if it lies outside the data.
static uint64_t jump_table_entry(const Script *s, const Insn *in, uint32_t i) {
	uint32_t count = sa_rd32(in->o), toff = sa_rd32(in->o + 4);
	if (s->data_block == NO_OFFSET || i >= count) {
		return NO_OFFSET;
	}
	uint64_t at = s->data_block + toff + 4ull * i;
	return at + 4 > s->size || in_code(s, at) || in_code(s, at + 3) ? NO_OFFSET : at;
}

static int mark_code_refs(Script *s, const Insn *in) {
	const char *layout = sa_op_layout(in->op);
	int64_t target;
	if (layout[0] == 'J') {
		target = jump_target(in);
		return target < 0 ? sa_fail(s, "jump at 0x%x leaves the code", in->pos)
		                  : sa_code_label(s, (uint32_t)target, in->pos);
	}
	if ((layout[0] == 'P' || layout[0] == 'F' || layout[0] == 'p') && in->o[0] == 0) {
		return sa_code_label(s, code_ref(in, layout[0]), in->pos);
	}
	if (layout[0] != 'T') {
		return 0;
	}
	uint32_t count = sa_rd32(in->o);
	for (uint32_t i = 0; i < count; i++) {
		uint64_t at = jump_table_entry(s, in, i);
		if (at == NO_OFFSET) {
			return sa_fail(s, "jump table of the instruction at code 0x%x is outside the data (entry %u)", in->pos, i);
		}
		target = (int64_t)in->pos + 2 + (int32_t)sa_rd32(s->d + at);
		if (target < 0 || sa_code_label(s, (uint32_t)target, in->pos) != 0) {
			return sa_fail(s, "jump table entry %u of the instruction at code 0x%x is outside the code", i, in->pos);
		}
	}
	return 0;
}

void sa_label_name(const Script *s, uint32_t pos, char *buf, size_t n) {
	if (pos == s->code_size) {
		snprintf(buf, n, "L_end");
		return;
	}
	int enter = 0;
	for (int lo = 0, hi = s->nins - 1; lo <= hi;) {
		int mid = (lo + hi) / 2;
		if (s->ins[mid].pos == pos) {
			enter = sa_is_enter(s->ins[mid].op);
			break;
		}
		if (s->ins[mid].pos < pos) {
			lo = mid + 1;
		} else {
			hi = mid - 1;
		}
	}
	snprintf(buf, n, "%s_%06x", enter ? "F" : "L", pos);
}

static void write_operands(const Script *s, const Insn *in, FILE *out) {
	const char *layout = sa_op_layout(in->op);
	char label[32];
	int at = 0;
	for (const char *c = layout; *c; c++) {
		fprintf(out, "%s", c == layout ? " " : ", ");
		switch (*c) {
		case '1': fprintf(out, "0x%x", in->o[at]); at += 1; break;
		case '2': fprintf(out, "0x%x", sa_rd16(in->o + at)); at += 2; break;
		case '4': fprintf(out, "0x%x", sa_rd32(in->o + at)); at += 4; break;
		case '8': fprintf(out, "0x%llx", (unsigned long long)sa_rd64(in->o + at)); at += 8; break;
		case 'J':
			sa_label_name(s, (uint32_t)jump_target(in), label, sizeof(label));
			fprintf(out, "%s", label);
			break;
		case 'P': case 'F': case 'p': {
			uint32_t off = code_ref(in, *c);
			sa_label_name(s, off, label, sizeof(label));
			if (in->o[0] == 0) {
				fprintf(out, "0x0, %s", label);
			} else {
				fprintf(out, "0x%x, 0x%x", in->o[0], off);
			}
			if (*c == 'F') {
				fprintf(out, ", 0x%x", sa_rd32(in->o + 1) & SA_FUNC_REF_FLAGS);
			}
			break;
		}
		case 'T': {
			uint32_t count = sa_rd32(in->o);
			fprintf(out, "0x%x, 0x%x, [", count, sa_rd32(in->o + 4));
			for (uint32_t i = 0; i < count; i++) {
				int32_t rel = (int32_t)sa_rd32(s->d + jump_table_entry(s, in, i));
				sa_label_name(s, (uint32_t)((int64_t)in->pos + 2 + rel), label, sizeof(label));
				fprintf(out, "%s%s", i ? ", " : "", label);
			}
			fprintf(out, "]");
			break;
		}
		default:
			for (int i = 0; i < in->len; i++) {
				fprintf(out, "%s%02x", i ? " " : "", in->o[i]);
			}
			break;
		}
	}
}

void sa_write_code(const Script *s, FILE *out) {
	char label[32];
	for (int i = 0; i < s->nins; i++) {
		const Insn *in = &s->ins[i];
		if (s->labeled[in->pos]) {
			sa_label_name(s, in->pos, label, sizeof(label));
			fprintf(out, "%s:\n", label);
		}
		fprintf(out, "    %s", sa_op_name(in->op));
		write_operands(s, in, out);
		fprintf(out, "    ; %06x\n", in->pos);
	}
	if (s->labeled[s->code_size]) {
		fprintf(out, "L_end:\n");
	}
}

int main(int argc, char **argv) {
	if (argc != 4) {
		fprintf(stderr, "usage: %s <vm.cfg> <script.bin> <out.sasm>\n", argv[0]);
		return 2;
	}
	if (vm_cfg_load(argv[1], &g_cfg) != 0 || sa_ops_init(&g_cfg) != 0) {
		return 1;
	}
	static Script s;
	if (load_script(&s, argv[2]) != 0 || decode_code(&s) != 0) {
		return 1;
	}
	for (int i = 0; i < s.nins; i++) {
		if (mark_code_refs(&s, &s.ins[i]) != 0) {
			return 1;
		}
	}
	if (sa_find_blocks(&s) != 0 || sa_collect_items(&s) != 0) {
		return 1;
	}
	FILE *out = fopen(argv[3], "w");
	if (!out) {
		perror(argv[3]);
		return 1;
	}
	sa_write_blocks(&s, out);
	if (fclose(out) != 0) {
		perror(argv[3]);
		return 1;
	}
	return 0;
}

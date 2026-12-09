// scrasm: lay the blocks out again and write the resource.
//
// Blocks keep their order, their alignment and any padding beyond it (pad, < 16 bytes).
// The block marked as the start of the tail chunk goes to the next 64 KiB boundary; a file without a
// tail chunk that ends up larger than 64 KiB becomes one chunk padded to a 64 KiB multiple. This
// matches all 745 Xbox files (SCRASM.md, "Resource layout").
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "scrasm_asm.h"

#define CHUNK_UNIT 0x10000ull
#define PAGEMAP_HEADER 16
#define PAGEMAP_ENTRY 8
#define PAGEMAP_COUNT 8
#define REL8_MIN (-128)
#define REL8_MAX 127
#define U16_MAX 0xFFFFu
#define LAYOUT_TRIES 4

typedef struct {
	uint64_t file_off;
	uint32_t value;
	int line;
} Write32;

static uint64_t round_up(uint64_t v, uint64_t unit) { return (v + unit - 1) / unit * unit; }

static uint64_t block_size(const Asm *a, const AsmBlock *b) {
	if (b->is_code) {
		return a->pos;
	}
	return b->pagemap ? PAGEMAP_HEADER + PAGEMAP_ENTRY * (uint64_t)a->chunks : b->size;
}

// Places every block; returns the end of the last one.
static uint64_t place(Asm *a, int use_tail) {
	uint64_t pos = 0;
	for (int i = 0; i < a->nblocks; i++) {
		AsmBlock *b = &a->blocks[i];
		b->start = use_tail && b->tail ? round_up(pos, CHUNK_UNIT) : round_up(pos, (uint64_t)b->align) + b->pad;
		pos = b->start + block_size(a, b);
	}
	return pos;
}

static const AsmBlock *tail_block(const Asm *a) {
	for (int i = 0; i < a->nblocks; i++) {
		if (a->blocks[i].tail) {
			return &a->blocks[i];
		}
	}
	return NULL;
}

// File size and chunk count. The page map size depends on the chunk count, so repeat until stable.
static int plan(Asm *a) {
	int use_tail = tail_block(a) != NULL;
	a->chunks = use_tail ? 2 : 1;
	for (int i = 0; i < LAYOUT_TRIES; i++) {
		uint64_t end = place(a, use_tail), size;
		int chunks = 1;
		if (use_tail) {
			uint64_t boundary = tail_block(a)->start;
			size = end + a->file_tail;
			chunks = 2;
			if (size - boundary >= CHUNK_UNIT || size % CHUNK_UNIT == 0) {
				use_tail = 0; // the tail no longer fits one tail chunk: one padded chunk instead
				a->chunks = 1;
				continue;
			}
		} else if (a->pad64k || end + a->file_tail > CHUNK_UNIT) {
			size = round_up(end, CHUNK_UNIT);
		} else {
			size = end + a->file_tail;
		}
		if (chunks == a->chunks) {
			a->size = size;
			return 0;
		}
		a->chunks = chunks;
	}
	fprintf(stderr, "%s: layout did not settle\n", a->path);
	return -1;
}

// ---- code

static int resolve_jump(Asm *a, AsmInsn *in, int64_t t) {
	int64_t rel = t - ((int64_t)in->pos + 2);
	if (g_cfg.lens[in->op] == 1 && (rel < REL8_MIN || rel > REL8_MAX)) {
		return asm_fail(a, "%s to %s is out of rel8 range (displacement %lld); use a rel32 jump", sa_op_name(in->op),
		                a->labels[in->ref].name, (long long)rel);
	}
	if (g_cfg.lens[in->op] == 1) {
		in->o[0] = (uint8_t)(int8_t)rel;
	} else {
		sa_wr32(in->o, (uint32_t)(int32_t)rel);
	}
	return 0;
}

static int resolve_insn(Asm *a, AsmInsn *in) {
	const char *layout = sa_op_layout(in->op);
	if (in->ref < 0) {
		return 0;
	}
	int64_t t = asm_label_pos(a, in->ref, LBL_CODE, in->line);
	if (t < 0) {
		return -1;
	}
	if (layout[0] == 'J') {
		return resolve_jump(a, in, t);
	}
	if (layout[0] == 'F' && (t & SA_FUNC_REF_FLAGS)) {
		return asm_fail(a, "%s target %s collides with the flag bits", sa_op_name(in->op), a->labels[in->ref].name);
	}
	if (layout[0] == 'P' || layout[0] == 'F') {
		sa_wr32(in->o + 1, (uint32_t)t | in->flags);
		return 0;
	}
	if (t > U16_MAX) {
		return asm_fail(a, "%s target %s at 0x%llx does not fit its 16-bit offset", sa_op_name(in->op),
		                a->labels[in->ref].name, (long long)t);
	}
	sa_wr16(in->o + 1, (uint16_t)t);
	return 0;
}

static int encode_code(Asm *a, const AsmBlock *code) {
	for (int i = 0; i < a->nins; i++) {
		AsmInsn *in = &a->ins[i];
		if (resolve_insn(a, in) != 0) {
			return -1;
		}
		uint8_t *at = a->out + code->start + in->pos;
		sa_wr16(at, sa_encode_word(in->op));
		for (int k = 0; k < g_cfg.lens[in->op]; k++) {
			at[2 + k] = sa_encode_byte(&g_cfg, in->o[k], k);
		}
	}
	return 0;
}

// ---- data

static int64_t fix_value(Asm *a, const DataFix *f) {
	int64_t pos = asm_label_pos(a, f->label, f->kind == DF_PTR ? LBL_DATA : f->kind == DF_CODE32 ? LBL_CODE : LBL_BLOCK,
	                            f->line);
	if (pos < 0) {
		return -1;
	}
	const AsmBlock *b = &a->blocks[a->labels[f->label].block];
	uint64_t size = block_size(a, b);
	switch (f->kind) {
	case DF_PTR: return (int64_t)(SA_PAGE_BASE + b->start + (uint64_t)pos);
	case DF_CODE32: return pos;
	case DF_SIZE32: return (int64_t)size;
	default:
		if (size % f->rec) {
			return asm_fail(a, "block %s (0x%llx bytes) is not a whole number of %u-byte records", b->name,
			                (unsigned long long)size, f->rec);
		}
		return (int64_t)(size / f->rec);
	}
}

static int write_data_block(Asm *a, const AsmBlock *b) {
	if (b->pagemap) {
		a->out[b->start + PAGEMAP_COUNT] = (uint8_t)a->chunks;
		return 0;
	}
	memcpy(a->out + b->start, b->bytes, b->size);
	for (int i = 0; i < b->nfixes; i++) {
		const DataFix *f = &b->fixes[i];
		int64_t v = fix_value(a, f);
		if (v < 0) {
			return -1;
		}
		if (f->kind == DF_PTR) {
			sa_wr64(a->out + b->start + f->rel, (uint64_t)v);
		} else if ((uint64_t)v > UINT32_MAX) {
			a->line = f->line;
			return asm_fail(a, "value 0x%llx does not fit 32 bits", (unsigned long long)v);
		} else {
			sa_wr32(a->out + b->start + f->rel, (uint32_t)v);
		}
	}
	return 0;
}

static int cmp_write(const void *x, const void *y) {
	uint64_t p = ((const Write32 *)x)->file_off, q = ((const Write32 *)y)->file_off;
	return (p > q) - (p < q);
}

// Jump-table entries (op 158) in the +0xF0 block, relative to the switch instruction + 2.
static int write_jump_tables(Asm *a, const AsmBlock *code) {
	uint64_t data = sa_rd64(a->out + SA_HDR_DATA_BLOCK) - SA_PAGE_BASE;
	Write32 *w = NULL;
	int n = 0, cap = 0;
	for (int i = 0; i < a->nins; i++) {
		const AsmInsn *in = &a->ins[i];
		for (uint32_t k = 0; k < in->ntable; k++) {
			int64_t t = asm_label_pos(a, in->table[k], LBL_CODE, in->line);
			uint64_t at = data + sa_rd32(in->o + 4) + 4ull * k;
			if (t < 0) {
				return -1;
			}
			if (data >= a->size || at + 4 > a->size || (at + 4 > code->start && at < code->start + a->pos)) {
				return asm_fail(a, "jump table entry at 0x%llx is outside the data", (unsigned long long)at);
			}
			w = asm_grow(w, &cap, n + 1, sizeof(Write32));
			w[n++] = (Write32){at, (uint32_t)(int32_t)(t - ((int64_t)in->pos + 2)), in->line};
		}
	}
	qsort(w, (size_t)n, sizeof(Write32), cmp_write);
	for (int i = 0; i < n; i++) {
		if (i > 0 && w[i - 1].file_off + 4 > w[i].file_off &&
		    (w[i - 1].file_off != w[i].file_off || w[i - 1].value != w[i].value)) {
			a->line = w[i].line;
			return asm_fail(a, "conflicting jump-table writes at 0x%llx (also line %d)",
			                (unsigned long long)w[i].file_off, w[i - 1].line);
		}
		sa_wr32(a->out + w[i].file_off, w[i].value);
	}
	free(w);
	return 0;
}

int asm_layout_and_write(Asm *a) {
	if (plan(a) != 0) {
		return -1;
	}
	a->out = calloc(a->size, 1);
	if (!a->out) {
		fprintf(stderr, "scrasm: out of memory\n");
		return -1;
	}
	const AsmBlock *code = &a->blocks[a->code];
	for (int i = 0; i < a->nblocks; i++) {
		const AsmBlock *b = &a->blocks[i];
		if (!b->is_code && write_data_block(a, b) != 0) {
			return -1;
		}
	}
	return encode_code(a, code) != 0 ? -1 : write_jump_tables(a, code);
}

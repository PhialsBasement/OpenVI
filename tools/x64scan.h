// Shared helpers for exe pattern finders: PE32+ image loading, .pdata function bounds, and
// capstone x86-64 decoding with rip-relative and general-purpose-register helpers.
// Single-translation-unit tools only: it defines the capstone handle `cs`.
#ifndef X64SCAN_H
#define X64SCAN_H

#include <capstone/capstone.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_SECTIONS 96

struct section {
	char name[9];
	uint32_t va, vsize, raw, rawsize;
};

struct image {
	uint8_t *data;
	size_t size;
	uint64_t base;
	struct section sec[MAX_SECTIONS];
	int nsec;
	const uint8_t *pdata;
	size_t npdata;
	const struct section *text;
};

static csh cs;

// ---- PE image -------------------------------------------------------------------------------

static inline uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static inline const uint8_t *va_ptr(const struct image *img, uint64_t va, size_t need) {
	if (va < img->base) {
		return NULL;
	}
	uint64_t rva = va - img->base;
	for (int i = 0; i < img->nsec; i++) {
		const struct section *s = &img->sec[i];
		if (rva < s->va || rva + need > (uint64_t)s->va + s->rawsize) {
			continue;
		}
		uint64_t off = s->raw + (rva - s->va);
		return off + need <= img->size ? img->data + off : NULL;
	}
	return NULL;
}

static inline int in_text(const struct image *img, uint64_t va) {
	uint64_t lo = img->base + img->text->va;
	return va >= lo && va < lo + img->text->vsize;
}

static inline int load_image(const char *path, struct image *img) {
	FILE *f = fopen(path, "rb");
	if (!f) {
		perror(path);
		return -1;
	}
	fseek(f, 0, SEEK_END);
	img->size = (size_t)ftell(f);
	fseek(f, 0, SEEK_SET);
	img->data = malloc(img->size);
	if (!img->data || fread(img->data, 1, img->size, f) != img->size) {
		fprintf(stderr, "%s: read failed\n", path);
		fclose(f);
		return -1;
	}
	fclose(f);
	const uint8_t *d = img->data;
	if (img->size < 0x400 || d[0] != 'M' || d[1] != 'Z') {
		fprintf(stderr, "%s: not a PE file\n", path);
		return -1;
	}
	uint32_t pe = rd32(d + 0x3C);
	if (pe + 0x108 > img->size || rd32(d + pe) != 0x4550 || d[pe + 0x18] != 0x0B || d[pe + 0x19] != 0x02) {
		fprintf(stderr, "%s: not a PE32+ image\n", path);
		return -1;
	}
	img->nsec = d[pe + 6] | d[pe + 7] << 8;
	uint32_t opt = pe + 0x18, opt_size = d[pe + 0x14] | d[pe + 0x15] << 8;
	uint32_t sh = opt + opt_size;
	if (img->nsec > MAX_SECTIONS || sh + (uint64_t)img->nsec * 40 > img->size) {
		fprintf(stderr, "%s: bad section table\n", path);
		return -1;
	}
	img->base = rd64(d + opt + 24);
	for (int i = 0; i < img->nsec; i++) {
		struct section *s = &img->sec[i];
		const uint8_t *h = d + sh + i * 40;
		memcpy(s->name, h, 8);
		s->name[8] = 0;
		s->vsize = rd32(h + 8);
		s->va = rd32(h + 12);
		s->rawsize = rd32(h + 16);
		s->raw = rd32(h + 20);
		if (!strcmp(s->name, ".text")) {
			img->text = s;
		}
	}
	uint32_t exc_rva = rd32(d + opt + 112 + 3 * 8), exc_size = rd32(d + opt + 112 + 3 * 8 + 4);
	img->pdata = va_ptr(img, img->base + exc_rva, exc_size);
	img->npdata = img->pdata ? exc_size / 12 : 0;
	if (!img->text || !img->npdata) {
		fprintf(stderr, "%s: missing .text or exception directory\n", path);
		return -1;
	}
	return 0;
}

// [start, end) of the function containing va, from the exception directory (.pdata is sorted).
// Returns 0 if va is not inside a function.
static inline int func_bounds(const struct image *img, uint64_t va, uint64_t *start, uint64_t *end) {
	uint32_t rva = (uint32_t)(va - img->base);
	size_t lo = 0, hi = img->npdata;
	while (lo < hi) {
		size_t mid = (lo + hi) / 2;
		if (rd32(img->pdata + mid * 12) <= rva) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	if (lo == 0) {
		return 0;
	}
	const uint8_t *e = img->pdata + (lo - 1) * 12;
	if (rva >= rd32(e + 4)) {
		return 0;
	}
	*start = img->base + rd32(e);
	*end = img->base + rd32(e + 4);
	return 1;
}

// Start of the function containing va, or 0.
static inline uint64_t func_start(const struct image *img, uint64_t va) {
	uint64_t start, end;
	return func_bounds(img, va, &start, &end) ? start : 0;
}

// ---- disassembly helpers --------------------------------------------------------------------

static inline int disasm(const struct image *img, uint64_t va, cs_insn *insn) {
	const uint8_t *p = va_ptr(img, va, 1);
	if (!p) {
		return 0;
	}
	size_t avail = (size_t)(img->data + img->size - p);
	size_t n = avail < 16 ? avail : 16;
	uint64_t addr = va;
	return cs_disasm_iter(cs, &p, &n, &addr, insn);
}

static inline const cs_x86 *x86(const cs_insn *insn) { return &insn->detail->x86; }

static inline uint64_t rip_target(const cs_insn *insn, const cs_x86_op *op) {
	return insn->address + insn->size + (uint64_t)op->mem.disp;
}

// The rip-relative memory operand of insn, or NULL.
static inline const cs_x86_op *rip_operand(const cs_insn *insn) {
	for (int i = 0; i < x86(insn)->op_count; i++) {
		const cs_x86_op *op = &x86(insn)->operands[i];
		if (op->type == X86_OP_MEM && op->mem.base == X86_REG_RIP) {
			return op;
		}
	}
	return NULL;
}

__attribute__((unused)) static const x86_reg GPR_FAMILIES[16][5] = {
	{X86_REG_RAX, X86_REG_EAX, X86_REG_AX, X86_REG_AL, X86_REG_AH},
	{X86_REG_RBX, X86_REG_EBX, X86_REG_BX, X86_REG_BL, X86_REG_BH},
	{X86_REG_RCX, X86_REG_ECX, X86_REG_CX, X86_REG_CL, X86_REG_CH},
	{X86_REG_RDX, X86_REG_EDX, X86_REG_DX, X86_REG_DL, X86_REG_DH},
	{X86_REG_RSI, X86_REG_ESI, X86_REG_SI, X86_REG_SIL, X86_REG_INVALID},
	{X86_REG_RDI, X86_REG_EDI, X86_REG_DI, X86_REG_DIL, X86_REG_INVALID},
	{X86_REG_RBP, X86_REG_EBP, X86_REG_BP, X86_REG_BPL, X86_REG_INVALID},
	{X86_REG_RSP, X86_REG_ESP, X86_REG_SP, X86_REG_SPL, X86_REG_INVALID},
	{X86_REG_R8, X86_REG_R8D, X86_REG_R8W, X86_REG_R8B, X86_REG_INVALID},
	{X86_REG_R9, X86_REG_R9D, X86_REG_R9W, X86_REG_R9B, X86_REG_INVALID},
	{X86_REG_R10, X86_REG_R10D, X86_REG_R10W, X86_REG_R10B, X86_REG_INVALID},
	{X86_REG_R11, X86_REG_R11D, X86_REG_R11W, X86_REG_R11B, X86_REG_INVALID},
	{X86_REG_R12, X86_REG_R12D, X86_REG_R12W, X86_REG_R12B, X86_REG_INVALID},
	{X86_REG_R13, X86_REG_R13D, X86_REG_R13W, X86_REG_R13B, X86_REG_INVALID},
	{X86_REG_R14, X86_REG_R14D, X86_REG_R14W, X86_REG_R14B, X86_REG_INVALID},
	{X86_REG_R15, X86_REG_R15D, X86_REG_R15W, X86_REG_R15B, X86_REG_INVALID},
};

// Index 0..15 of the general-purpose register family, or -1.
static inline int gpr(x86_reg r) {
	if (r == X86_REG_INVALID) {
		return -1;
	}
	for (int f = 0; f < 16; f++) {
		for (int w = 0; w < 5; w++) {
			if (GPR_FAMILIES[f][w] == r) {
				return f;
			}
		}
	}
	return -1;
}

static inline int op_reg(const cs_insn *insn, int i) {
	const cs_x86_op *op = &x86(insn)->operands[i];
	return op->type == X86_OP_REG ? gpr(op->reg) : -1;
}

static inline int writes_gpr(const cs_insn *insn, int family) {
	cs_regs rd, wr;
	uint8_t nrd, nwr;
	if (cs_regs_access(cs, insn, rd, &nrd, wr, &nwr) != CS_ERR_OK) {
		return 1;
	}
	for (int i = 0; i < nwr; i++) {
		if (gpr(wr[i]) == family) {
			return 1;
		}
	}
	return 0;
}

#endif

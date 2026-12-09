// scrasm: shared state of the assembler (scrasm.c: text parser, scrasm_layout.c: layout and output).
#ifndef SCRASM_ASM_H
#define SCRASM_ASM_H

#include "scrasm_ops.h"

enum { LBL_DATA, LBL_CODE, LBL_BLOCK };
enum { DF_PTR, DF_CODE32, DF_SIZE32, DF_COUNT32 };

typedef struct {
	char *name;
	int kind;    // LBL_*
	int block;   // LBL_DATA / LBL_BLOCK
	int64_t pos; // LBL_DATA: offset in the block; LBL_CODE: code offset; -1 until defined
	int line;
} Label;

typedef struct {
	uint64_t rel; // offset in the block
	int kind;     // DF_*
	int label;
	uint32_t rec;
	int line;
} DataFix;

typedef struct {
	char *name;
	int is_code, tail, pagemap, line;
	uint64_t pad; // bytes after the aligned end of the previous block (a multiple of align, < 16)
	int align;
	uint8_t *bytes; // data blocks
	uint64_t size, cap;
	DataFix *fixes;
	int nfixes, cap_fixes;
	uint64_t start; // set by the layout
} AsmBlock;

typedef struct {
	int line;
	uint32_t pos;
	uint16_t op;
	uint8_t o[VM_MAX_OPERAND]; // plain operand bytes; label fields are filled in when resolved
	int ref;                   // label of a J/P/F/p field, -1 if none
	uint32_t flags;            // F: flag bits OR-ed into the code offset
	int *table;                // T: one label per jump-table entry
	uint32_t ntable;
} AsmInsn;

typedef struct {
	uint32_t from, to;
} NativePair;

typedef struct {
	const char *path;
	int line;
	AsmBlock *blocks;
	int nblocks, cap_blocks;
	int cur;       // block being filled, -1 outside blocks
	int code;      // index of the code block, -1 if none yet
	int tail_next; // next block starts the tail chunk
	int pad64k, have_end;
	uint64_t file_tail;
	AsmInsn *ins;
	int nins, cap_ins;
	uint32_t pos; // code size so far
	Label *labels;
	int nlabels, cap_labels;
	int *label_hash;
	NativePair *natives;
	int nnatives;
	// layout result
	uint8_t *out;
	uint64_t size;
	int chunks;
} Asm;

extern struct vm_cfg g_cfg;

__attribute__((format(printf, 2, 3))) int asm_fail(const Asm *a, const char *fmt, ...);
void *asm_grow(void *p, int *cap, int need, size_t elem);
int64_t asm_label_pos(Asm *a, int label, int want_kind, int line);
int asm_layout_and_write(Asm *a);

#endif

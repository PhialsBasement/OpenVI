// scrasm_dis: shared state of the disassembler (scrasm_dis.c: code, scrasm_blocks.c: data blocks).
#ifndef SCRASM_DIS_H
#define SCRASM_DIS_H

#include <stdio.h>

#include "scrasm_ops.h"

#define SA_MAX_BLOCKS 32
#define NO_OFFSET UINT64_MAX

typedef struct {
	uint32_t pos;
	uint16_t op;
	uint8_t len;
	uint8_t o[VM_MAX_OPERAND];
} Insn;

// Typed values inside data blocks.
enum { IT_PTR, IT_CODE32, IT_SIZE32, IT_COUNT32 };

typedef struct {
	uint64_t off;    // file offset of the value
	int kind;        // IT_*
	uint64_t target; // IT_PTR: file offset pointed at; IT_CODE32: code offset
	int block;       // IT_SIZE32 / IT_COUNT32: block measured
	uint32_t rec;    // IT_COUNT32: record size
} Item;

typedef struct {
	uint64_t start, size;
	int field;        // header field that points at the block (0 for the header itself)
	const char *name; // also the label of its first byte
	int align;        // alignment of the original offset (at most 16)
	int tail;         // first block of the second resource chunk
	int pagemap;      // the +0x08 page map in its file form (written by scrasm)
} Block;

typedef struct {
	const char *path;
	uint8_t *d;
	size_t size;
	uint64_t code_at;
	uint32_t code_size;
	const uint8_t *code;
	uint64_t data_block; // +0xF0 block (jump tables), NO_OFFSET if absent
	Insn *ins;
	int nins;
	uint8_t *is_start; // code_size + 1 entries; the end of code counts as a label position
	uint8_t *labeled;
	Block blocks[SA_MAX_BLOCKS];
	int nblocks;
	int chunks;    // 1 or 2 resource chunks
	int pad64k;    // one chunk, padded to a multiple of 64 KiB
	Item *items;
	int nitems;
	uint64_t *labels; // sorted file offsets of pointer targets that are not block starts
	int nlabels;
} Script;

extern struct vm_cfg g_cfg;

__attribute__((format(printf, 2, 3))) int sa_fail(const Script *s, const char *fmt, ...);
uint64_t sa_file_ptr(const Script *s, uint64_t v, uint64_t need);
int sa_code_label(Script *s, uint32_t target, uint64_t from);
void sa_label_name(const Script *s, uint32_t pos, char *buf, size_t n);
void sa_write_code(const Script *s, FILE *out);

// scrasm_blocks.c
int sa_find_blocks(Script *s);
int sa_collect_items(Script *s);
void sa_write_blocks(const Script *s, FILE *out);

#endif

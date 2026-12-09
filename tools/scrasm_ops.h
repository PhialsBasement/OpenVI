// scrasm: shared definitions for the script assembler (scrasm) and its disassembler (scrasm_dis).
// Text format and usage: SCRASM.md.
#ifndef SCRASM_OPS_H
#define SCRASM_OPS_H

#include <stddef.h>
#include <stdint.h>

#include "vmcfg.h"

#define SA_PAGE_BASE 0x50000000ull

// Header fields used by the assembler (see SCRIPT_VM.md, ps5_parity.md).
#define SA_HDR_TYPE 0x18
#define SA_HDR_MAGIC 0x1C
#define SA_HDR_CLASS_COUNT 0x2C
#define SA_HDR_CLASS_TABLE 0x30
#define SA_HDR_FUNC_REC_COUNT 0x58
#define SA_HDR_FUNC_RECS 0x60
#define SA_HDR_TRAILER 0xBC     // u32 code offset of the stub after the last function
#define SA_HDR_FUNC2 0xC0       // u32 code offset of a function (3 library scripts), else 0xFFFFFFFF
#define SA_HDR_CODE 0xE8
#define SA_HDR_DATA_BLOCK 0xF0
#define SA_HDR_CODE_SIZE 0xF8
#define SA_HDR_ENTRIES 0x100
#define SA_HEADER_SIZE 0x180

#define SA_CLASS_RECORD_SIZE 136
#define SA_CLASS_METHODS 0x58     // qword table: low 32 bits code offset, bits 32..39 page
#define SA_CLASS_METHOD_COUNT 0x7E
#define SA_FUNC_REC_SIZE 32       // +0x60 records: u32 hash, u32 code offset, ...
#define SA_FUNC_REC_CODE 4
#define SA_ENTRY_SIZE 12          // +0x100 records: u32 hash, u32 code offset, u32 0 or 1
#define SA_ENTRY_CODE 4
#define SA_ENTRY_MARK 8
#define SA_NO_CODE 0xFFFFFFFFu // a data code offset of all ones means "no function"
#define SA_FUNC_REF_FLAGS 0xC0000000u // op 126: top bits of the offset are flags (0x40000000 seen)

// Opcodes with a fixed meaning for the assembler (indices of this VM build).
enum {
	SA_OP_FUNC_REF = 126, // page, u32 code offset with flag bits (SA_FUNC_REF_FLAGS)
	SA_OP_ENTER = 131,
	SA_OP_ENTER_WIDE = 132,
	SA_OP_CALL_PTR32 = 133, // page, u32 code offset
	SA_OP_CALL_PTR16 = 134, // page, u16 code offset
	SA_OP_NATIVE = 139,     // u32 native RVA, u8 argc, u8 retc
	SA_OP_JUMP_TABLE = 158, // u32 count, u32 table offset in the +0xF0 block
	SA_OP_ENTER_ALIGNED = 398,
};

// Operand layout codes (one character per field):
//   1 2 4 8  little-endian unsigned field of that many bytes
//   J        jump displacement (whole operand, rel8 or rel32), written as a label
//   P / p    page byte + u32 / u16 code offset; page 0 offsets are written as labels
//   F        like P, with the SA_FUNC_REF_FLAGS bits of the u32 written as a third field
//   T        jump table: u32 count, u32 table offset, then the targets as labels
//   r        raw decoded bytes (the default)
#define SA_MAX_LAYOUT 8

int sa_ops_init(const struct vm_cfg *cfg);
const char *sa_op_name(int op);
int sa_op_lookup(const char *name);
const char *sa_op_layout(int op);
int sa_op_is_jump(int op);
int sa_is_enter(int op);
uint16_t sa_encode_word(int op);
uint8_t sa_encode_byte(const struct vm_cfg *cfg, uint8_t plain, int i);

uint8_t *sa_read_file(const char *path, size_t *size);
uint16_t sa_rd16(const uint8_t *b);
uint32_t sa_rd32(const uint8_t *b);
uint64_t sa_rd64(const uint8_t *b);
void sa_wr16(uint8_t *b, uint16_t v);
void sa_wr32(uint8_t *b, uint32_t v);
void sa_wr64(uint8_t *b, uint64_t v);

#endif

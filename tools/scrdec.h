// scrdec: decompiler for the GTA VI script VM (see SCRIPT_VM.md, scrdis.c).
// Shared types for scrdec*.c.
#ifndef SCRDEC_H
#define SCRDEC_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "vmcfg.h"

#define PAGE_BASE 0x50000000ull
#define CLASS_RECORD_SIZE 136
#define PAGE_ENTRY_SIZE 24
#define MAX_PROGRAMS 1024
#define MAX_SWITCH_CASES 4096

// Opcodes with fixed meaning used across files (indices of this build).
enum {
	OP_ENTER = 131,
	OP_ENTER_WIDE = 132,
	OP_ENTER_ALIGNED = 398,
	OP_CALL_PTR32 = 133,
	OP_CALL_PTR16 = 134,
	OP_RETURN = 144,
	OP_RETURN_VALUE = 145,
	OP_RETURN_MULTI = 146,
	OP_JMP32 = 156,
	OP_JMP8 = 157,
	OP_SWITCH = 158,
	OP_NATIVE = 139,
	OP_CUTSCENE_REQUEST_RVA = 0x04bf3120,
};

typedef struct {
	uint32_t pos;    // code-block offset
	uint16_t op;     // opcode index
	uint8_t len;     // operand bytes
	uint8_t o[VM_MAX_OPERAND];
} Insn;

typedef struct {
	uint32_t name_hash;
	uint32_t static_off;
	uint32_t first_id;
	uint32_t end_id;
	int prog; // index into the program table, -1 if not in the archive
} Page;

typedef struct {
	uint32_t file_off;   // archive offset from the file name (0x76e000)
	char ident[48];      // C identifier: script name or s<offset>
	char name[64];       // script name or "-"
	char name_status[96];
	uint32_t name_hash;
	uint8_t *data;
	size_t size;
	const uint8_t *code;
	uint32_t code_size;
	uint64_t data_block; // file offset of the +0xF0 block (switch tables)
	uint32_t npages;
	Page *pages;
	uint32_t nclasses;
	uint64_t class_table; // file offset
} Program;

// Stack effect of one instruction.
enum { EFF_KNOWN, EFF_KEYED, EFF_SITE, EFF_BAD };
typedef struct {
	int pops;
	int pushes;
	int kind;      // EFF_*
	uint64_t key;  // EFF_KEYED: inference key; the unknown is "pushes" unless key_pops
	int key_pops;  // the unknown is the pop count
} Effect;

// ---- scrdec_prog.c
extern struct vm_cfg g_cfg;
extern Program g_progs[MAX_PROGRAMS];
extern int g_nprogs;
int prog_load_all(const char *dir);
int prog_by_hash(uint32_t name_hash);
int prog_by_offset(uint32_t file_off);
int decode_at(const Program *p, uint32_t pos, Insn *out);
int decode_all(const Program *p, Insn **out);
int is_enter(int op);
int enter_nargs(const Insn *in);
int enter_nlocals(const Insn *in);
int insn_is_jump(int op);
int insn_is_cond_jump(int op);
uint32_t jump_target(const Insn *in);
int switch_targets(const Program *p, const Insn *in, uint32_t *targets, int max);
int func_returns(int prog, uint32_t off, int *nargs, int *nret);
void collect_function_starts(void);
uint64_t file_ptr(const Program *p, uint64_t v, uint64_t need);
void for_each_interface_slot(void (*fn)(uint32_t, uint32_t, int, int, uint64_t));
void resolve_interface_returns(void);
int is_func_start(int prog, uint32_t pos);
int class_lookup(int prog, uint32_t id, int *out_prog, uint64_t *rec_off);
int class_size(int prog, uint32_t id);
int class_method_target(int prog, uint32_t id, int slot, uint64_t *target, int *tprog);
int page_of_id(const Program *p, uint32_t id);
const char *prog_ident(int prog);
uint16_t rd16(const uint8_t *b);
uint32_t rd32(const uint8_t *b);
uint64_t rd64(const uint8_t *b);

// ---- scrdec_tidy.c
// Finds the setter functions (body `a0->u32_0 = a1;`) of every program; call once after loading.
void tidy_find_setters(void);

// ---- scrdec_names.c
int names_load_script_names(const char *path);
int names_load_hash_tsv(const char *path);
int names_load_words(const char *path);
int names_load_natives_catalog(const char *path);
int names_load_natives_md(const char *path);
int names_load_engine_methods(const char *path);
int names_load_engine_types(const char *path);
int engine_vmethod(int type, int slot, int *owner, int *method);
uint32_t engine_type_hash(int type);
int names_load_text_tsv(const char *path);
int names_load_script_context(const char *path);
// Selects the script whose context hash_label uses.
void names_set_script(uint32_t file_off);
const char *hash_name(uint32_t h);
/* The current script's context for a hash (with its name or text in front), else its name, else its
 * English text in quotes (localization label), else NULL. */
const char *hash_label(uint32_t h);
const char *native_name(uint32_t rva);
int engine_method(int type, int method, int *argc, int *retc, uint32_t *ret_type, uint32_t *name_hash);
uint32_t joaat(const char *s);
const char *script_name_for(uint32_t file_off, char *status, size_t status_len);

// ---- scrdec_effect.c
void insn_effect(int prog, const Insn *in, Effect *e);
int op_count(const Insn *in);
int effect_lookup_key(uint64_t key, int *value);
void effect_set_key(uint64_t key, int value);
int infer_all(uint32_t only);
void effect_vote(uint64_t key, int value);
int effect_resolve_votes(void);
void effect_key_stats(int *resolved, int *unresolved);

// ---- scrdec_cfg.c
enum { T_FALL, T_JMP, T_COND, T_SWITCH, T_RET, T_BAD };

typedef struct {
	int first, last;   // instruction indices into Func.ins (inclusive)
	int term;          // T_*
	int nsucc;
	int *succ;         // block indices; T_COND: [taken, fallthrough]; T_SWITCH: cases..., default
	int height_in;     // stack slots at entry, -1 if unreachable
	int npred;
	int *pred;
} Block;

typedef struct {
	int prog;
	const Insn *ins;   // the function's instructions
	int nins;
	Effect *eff;
	Block *blocks;
	int nblocks;
	int *block_of;     // instruction index -> block index (-1 if not a block start)
	int nargs, nlocals, nret;
	// results of func_heights
	int merge_conflicts, exit_violations, underflows, bad_targets;
	int *height;       // stack height before each instruction, -1 if unreached
} Func;

int func_build(int prog, const Insn *ins, int nins, Func *f);
void func_effects(Func *f);
int func_heights(Func *f);
void func_free(Func *f);
int func_split(int prog, const Insn *ins, int nins, int **starts);
int func_resolve_unknowns(Func *f);

// ---- scrdec_lift.c / scrdec_struct.c
typedef struct {
	long insns_total;
	long insns_lifted;
	long insns_raw;
	long funcs;
	long funcs_unbalanced;
	long merge_conflicts;
	long exit_violations;
	long underflows;
	long gotos;
	long unknown_effects;
} DecStats;

typedef struct {
	int nfuncs;
	int cutscene_requests;
	int stage_calls;
	int end_calls;
	int mission_class;
	uint32_t hashes[256]; // name hashes passed to the cutscene request native
	int nhashes;
	uint32_t names[4096]; // constants that resolve to a known name
	int nnames;
} ScriptInfo;

int decompile_program(int prog, FILE *out, DecStats *st, ScriptInfo *info);

#endif

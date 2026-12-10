// scrdec: lifter and structurer internals shared by scrdec_lift*.c and scrdec_struct.c.
#ifndef SCRDEC_LIFT_H
#define SCRDEC_LIFT_H

#include <stdarg.h>

#include "scrdec.h"

// Operator precedence, higher binds tighter.
enum {
	P_COND = 3, P_LOR, P_LAND, P_BOR, P_BXOR, P_BAND, P_EQ, P_REL, P_SHIFT, P_ADD, P_MUL, P_UNARY,
	P_POSTFIX, P_ATOM
};

enum {
	V_IMPURE = 1,  // call or memory read: evaluate once, in order
	V_CONST = 2,   // c holds the value
	V_VAR = 4,     // a plain variable name
	V_TMPSLOT = 8, // slot `tslot` of temporary struct `tmp`
	V_TMPADDR = 16,// address of temporary struct `tmp`
	V_ADDR = 32,   // address of variable `s` (field access uses '.')
	V_FLOAT = 64,  // constant known to be a float
	V_STATIC = 128,// address of static (page `tmp`, offset `c`); fields address the static block
};

typedef struct {
	const char *s;    // rendered text
	const char *neg;  // negation of a boolean expression, or NULL
	int prec;
	int flags;
	uint64_t c;
	int cbits;        // constant width (32 or 64)
	int group;        // multi-slot value id (0 = single slot)
	int gidx, gsize;
	int tmp, tslot;
} Val;

typedef struct ArenaChunk ArenaChunk;
typedef struct {
	ArenaChunk *head;
} Arena;

typedef struct {
	const char *text;
	uint32_t addr;
} Stmt;

typedef struct {
	Stmt *stmts;
	int nstmts, cap;
	const char *cond_taken; // T_COND: condition under which the jump is taken
	const char *cond_fall;  // ... and its negation (the fallthrough condition)
	const char *switch_expr;
	uint32_t term_addr;
	int lifted;            // 0 = emitted as raw instructions
	Val *exit_stack;       // stack after the terminator's operands are popped
	int exit_h;
	int entry_decided;     // entry stack chosen (phi or shared value per slot)
	int merged;            // condition folded into the predecessor (short-circuit)
	char *phi;             // per entry slot: 1 = phi variable
} BlockOut;

#define TMP_MAX_SLOTS 64

typedef struct {
	Val slot[TMP_MAX_SLOTS];
	int nslots;
	int materialized;
	const char *name;
} TempStruct;

typedef struct {
	Func *f;
	Arena arena;
	BlockOut *bo;
	int cur;               // block being lifted
	uint32_t addr;         // instruction being lifted
	Val *stk;
	int sp, cap;
	int ntemps, ngroups;
	TempStruct *tmps;
	int ntmps, tmpcap;
	char *decl;            // declared temporaries, ", "-separated
	size_t decl_len, decl_cap;
	DecStats *st;
	ScriptInfo *info;
	int max_local, max_arg; // highest variable indices referenced
} Lifter;

// arena / text
void *arena_alloc(Arena *a, size_t n);
void arena_free(Arena *a);
const char *afmt(Lifter *L, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
const char *wrap(Lifter *L, const Val *v, int prec);
int mentions(const char *text, const char *name);

// values and the symbolic stack
Val mkval(const char *s, int prec, int flags);
Val mkconst(Lifter *L, uint64_t c, int bits);
Val mkfloat(Lifter *L, uint32_t bits);
const char *render(Lifter *L, Val v, int float_hint);
void push(Lifter *L, Val v);
Val pop(Lifter *L);
Val resolve_val(Lifter *L, Val v);
Val *peek(Lifter *L, int depth);
const char *pop_list(Lifter *L, int n, int float_hint);
void pop_vals(Lifter *L, int n, Val *out);
const char *render_list(Lifter *L, const Val *v, int n, int float_hint);
int new_tmp_struct(Lifter *L, int nslots);
const char *materialize(Lifter *L, int tmp);
void push_group(Lifter *L, const char *text, int prec, int n, int impure);
const char *new_temp(Lifter *L);
void emit(Lifter *L, uint32_t addr, const char *text);
void spill_all(Lifter *L, const char *assigned_var);
Val spill(Lifter *L, Val v, uint32_t addr);

// naming
const char *static_name(Lifter *L, int page, uint32_t off, const char *type);
const char *func_ref_name(Lifter *L, int page, uint32_t off);
const char *class_name(Lifter *L, uint32_t id);
const char *hash_comment(Lifter *L, uint32_t v);

// statement tidying before printing (scrdec_tidy.c, scrdec_tidy_handles.c, scrdec_tidy_locals.c)
#define TIDY_MAX_IDENT 32
void tidy_hash_boxes(Lifter *L);
void tidy_locals(Lifter *L);
int tidy_count_in(const char *text, const char *name);           // whole-identifier occurrences
int tidy_read_var(const char *s, const char *prefix, char *out); // "<prefix><digits>" at s; its length
const char *tidy_replace_ident(Lifter *L, const char *text, const char *name, const char *with); // first one
void tidy_compact(BlockOut *bo);                                 // drops NULL statements
const char *tidy_bit_test(Lifter *L, const char *e, int truth_context); // single-bit (x & m) == m
int tidy_writes_name(const char *stmt, const char *name); // assigns, steps or takes the address of name
int tidy_has_call(const char *v, size_t len);             // the first len chars call something
void tidy_handles(Lifter *L);
int tidy_escaped_slots(const Lifter *L, const unsigned char **out); // slots a call can reach via &lK

// per-opcode lifting
int lift_insn(Lifter *L, const Insn *in, const Effect *e);
void lift_raw(Lifter *L, const Insn *in);
const char *mnemonic_of(int op);

#endif

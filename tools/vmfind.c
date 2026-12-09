// Locate the script VM, its decode parameters, operand lengths and native-call path in a game exe.
//
// Everything is found by code shape, not addresses, so it can be rerun on a new build:
//   dispatch   jmp [base + index*8] whose table holds >= MIN_CASES pointers into .text,
//              preceded by imul index, imm (opcode scramble)
//   decode     vpbroadcastw (operand multiplier), vpxor [rip] (key), vpshufb [rip] (byte pick)
//   lengths    each handler is walked to the next opcode fetch: a load from [operand_ptr + N]
//              followed by vpxor with the first key gives operand_len = delta + N - 2.
//              Branches on "cmp index, imm" are resolved with the handler's own index.
//   natives    handler doing "add reg, [rip+G]" then "call reg"; G is the native base global.
//   loader     "cmp word [reg+18h], <script type>" taken from a sample script.
//
// usage: vmfind <exe> <sample_script.bin> <out_vm.cfg> [reference_lengths.tsv]
#include <capstone/capstone.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vmcfg.h"
#include "x64scan.h"

#define MIN_CASES 256
#define MAX_CASES 1024
#define TABLE_REACH 0x1000000          // handlers lie within 16 MiB of the dispatch jump
#define PROLOGUE_MAX 0x20000           // bytes swept from function start to the dispatch jump
#define WALK_BUDGET 3000               // instructions per handler walk, all paths together
#define LOOKAHEAD 10                   // instructions between operand load and its key xor
#define MAX_RESULTS 8
#define MAX_VISITS 4                   // per-pc visits across all paths of one handler walk

struct vm {
	uint64_t func, jmp, table;
	int cases;
	uint64_t handler[MAX_CASES];
	uint32_t scramble;
	x86_reg index_reg;     // 64-bit register holding the opcode index at dispatch
	x86_reg operand_reg;   // 64-bit register pointing at the current operands
	uint32_t mul;
	uint64_t key0_addr, key1_addr, shuffle_addr;
	int64_t buffer;        // rsp offset of the decoded operand buffer
};

static int debug_op = -1;

// ---- conditions -----------------------------------------------------------------------------

enum cond { C_NONE, C_E, C_NE, C_A, C_AE, C_B, C_BE, C_G, C_GE, C_L, C_LE };

static enum cond jcc_cond(unsigned id) {
	switch (id) {
	case X86_INS_JE: case X86_INS_SETE: case X86_INS_CMOVE: return C_E;
	case X86_INS_JNE: case X86_INS_SETNE: case X86_INS_CMOVNE: return C_NE;
	case X86_INS_JA: case X86_INS_SETA: case X86_INS_CMOVA: return C_A;
	case X86_INS_JAE: case X86_INS_SETAE: case X86_INS_CMOVAE: return C_AE;
	case X86_INS_JB: case X86_INS_SETB: case X86_INS_CMOVB: return C_B;
	case X86_INS_JBE: case X86_INS_SETBE: case X86_INS_CMOVBE: return C_BE;
	case X86_INS_JG: case X86_INS_SETG: case X86_INS_CMOVG: return C_G;
	case X86_INS_JGE: case X86_INS_SETGE: case X86_INS_CMOVGE: return C_GE;
	case X86_INS_JL: case X86_INS_SETL: case X86_INS_CMOVL: return C_L;
	case X86_INS_JLE: case X86_INS_SETLE: case X86_INS_CMOVLE: return C_LE;
	default: return C_NONE;
	}
}

static int is_cond_jump(unsigned id) {
	return id == X86_INS_JE || id == X86_INS_JNE || id == X86_INS_JA || id == X86_INS_JAE ||
	       id == X86_INS_JB || id == X86_INS_JBE || id == X86_INS_JG || id == X86_INS_JGE ||
	       id == X86_INS_JL || id == X86_INS_JLE;
}

static int is_setcc(unsigned id) {
	return id == X86_INS_SETE || id == X86_INS_SETNE || id == X86_INS_SETA || id == X86_INS_SETAE ||
	       id == X86_INS_SETB || id == X86_INS_SETBE || id == X86_INS_SETG || id == X86_INS_SETGE ||
	       id == X86_INS_SETL || id == X86_INS_SETLE;
}

// Result of "cmp a, b" then the condition; a is the small non-negative opcode index.
static int eval_cond(enum cond c, int64_t a, int64_t b) {
	uint64_t ua = (uint64_t)a, ub = (uint64_t)b;
	switch (c) {
	case C_E: return a == b;
	case C_NE: return a != b;
	case C_A: return ua > ub;
	case C_AE: return ua >= ub;
	case C_B: return ua < ub;
	case C_BE: return ua <= ub;
	case C_G: return a > b;
	case C_GE: return a >= b;
	case C_L: return a < b;
	case C_LE: return a <= b;
	default: return -1;
	}
}

// ---- dispatch -------------------------------------------------------------------------------

static int count_table(const struct image *img, uint64_t table, uint64_t jmp, struct vm *vm) {
	int n = 0;
	while (n < MAX_CASES) {
		const uint8_t *p = va_ptr(img, table + 8 * (uint64_t)n, 8);
		if (!p) {
			break;
		}
		uint64_t h = rd64(p);
		if (!in_text(img, h) || (h > jmp ? h - jmp : jmp - h) > TABLE_REACH) {
			break;
		}
		if (vm) {
			vm->handler[n] = h;
		}
		n++;
	}
	return n;
}

// Sweep from the function start to the jmp, collecting the table lea and the scramble imul.
static int check_dispatch(const struct image *img, uint64_t jmp_va, const cs_insn *jmp, struct vm *out) {
	const cs_x86_op *m = &x86(jmp)->operands[0];
	uint64_t start = func_start(img, jmp_va);
	if (!start || jmp_va - start > PROLOGUE_MAX) {
		return 0;
	}
	cs_insn *insn = cs_malloc(cs);
	uint64_t pc = start, table = 0;
	uint32_t scramble = 0;
	while (pc < jmp_va && disasm(img, pc, insn)) {
		const cs_x86_op *rip = rip_operand(insn);
		if (insn->id == X86_INS_LEA && rip && op_reg(insn, 0) == gpr(m->mem.base)) {
			table = rip_target(insn, rip);
		}
		if (insn->id == X86_INS_IMUL && x86(insn)->op_count == 3 && x86(insn)->operands[2].type == X86_OP_IMM) {
			scramble = (uint32_t)x86(insn)->operands[2].imm;
		}
		pc += insn->size;
	}
	cs_free(insn, 1);
	if (pc != jmp_va || !table || !scramble) {
		return 0;
	}
	int n = count_table(img, table, jmp_va, NULL);
	if (n < MIN_CASES || n <= out->cases) {
		return 0;
	}
	out->func = start;
	out->jmp = jmp_va;
	out->table = table;
	out->scramble = scramble;
	out->index_reg = GPR_FAMILIES[gpr(m->mem.index)][0];
	out->cases = count_table(img, table, jmp_va, out);
	return 1;
}

// jmp qword [base + index*8]: FF /4 with a SIB byte of scale 8, optional REX prefix.
static int find_dispatch(const struct image *img, struct vm *vm) {
	const uint8_t *t = img->data + img->text->raw;
	size_t n = img->text->rawsize;
	cs_insn *insn = cs_malloc(cs);
	for (size_t i = 1; i + 3 < n; i++) {
		if (t[i] != 0xFF || t[i + 1] != 0x24 || t[i + 2] < 0xC0) {
			continue;
		}
		size_t at = (t[i - 1] & 0xF0) == 0x40 ? i - 1 : i;
		uint64_t va = img->base + img->text->va + at;
		if (!disasm(img, va, insn) || insn->id != X86_INS_JMP) {
			continue;
		}
		const cs_x86_op *m = &x86(insn)->operands[0];
		if (m->type != X86_OP_MEM || m->mem.scale != 8 || m->mem.disp != 0 || m->mem.index == X86_REG_INVALID) {
			continue;
		}
		check_dispatch(img, va, insn, vm);
	}
	cs_free(insn, 1);
	return vm->cases > 0 ? 0 : -1;
}

// ---- decode parameters ----------------------------------------------------------------------

// Track "lea reg, [rsp+D]" so a later "vmovq [reg+E], xmm" gives the buffer at D+E.
static int decode_parameters(const struct image *img, struct vm *vm) {
	cs_insn *insn = cs_malloc(cs);
	int64_t lea_rsp[16];
	for (int i = 0; i < 16; i++) {
		lea_rsp[i] = INT64_MIN;
	}
	uint64_t pc = vm->func;
	while (pc < vm->jmp && disasm(img, pc, insn)) {
		const cs_x86 *x = x86(insn);
		const cs_x86_op *rip = rip_operand(insn);
		if (insn->id == X86_INS_VPBROADCASTW && rip) {
			const uint8_t *p = va_ptr(img, rip_target(insn, rip), 2);
			if (p) {
				vm->mul = p[0] | p[1] << 8;
			}
		}
		if (!vm->key0_addr && insn->id == X86_INS_VPXOR && rip) {
			vm->key0_addr = rip_target(insn, rip);
		}
		if (!vm->shuffle_addr && insn->id == X86_INS_VPSHUFB && rip) {
			vm->shuffle_addr = rip_target(insn, rip);
		}
		if (vm->operand_reg == X86_REG_INVALID && insn->id == X86_INS_LEA && x->op_count == 2 &&
		    x->operands[1].type == X86_OP_MEM && x->operands[1].mem.disp == 2 &&
		    x->operands[1].mem.index == X86_REG_INVALID && gpr(x->operands[1].mem.base) >= 0 &&
		    op_reg(insn, 0) >= 0) {
			vm->operand_reg = GPR_FAMILIES[op_reg(insn, 0)][0];
		}
		if (insn->id == X86_INS_LEA && x->op_count == 2 && x->operands[1].type == X86_OP_MEM &&
		    x->operands[1].mem.base == X86_REG_RSP && op_reg(insn, 0) >= 0) {
			lea_rsp[op_reg(insn, 0)] = x->operands[1].mem.disp;
		}
		if (vm->buffer == INT64_MIN && insn->id == X86_INS_VMOVQ && x->op_count >= 2 &&
		    x->operands[0].type == X86_OP_MEM && gpr(x->operands[0].mem.base) >= 0) {
			int64_t d = lea_rsp[gpr(x->operands[0].mem.base)];
			if (d != INT64_MIN) {
				vm->buffer = d + x->operands[0].mem.disp;
			}
		}
		pc += insn->size;
	}
	cs_free(insn, 1);
	const uint8_t expect_shuffle[8] = {0, 2, 4, 6, 8, 10, 12, 14};
	const uint8_t *shuffle = va_ptr(img, vm->shuffle_addr, 8);
	if (!vm->mul || !vm->key0_addr || vm->operand_reg == X86_REG_INVALID || vm->buffer == INT64_MIN ||
	    !shuffle || memcmp(shuffle, expect_shuffle, 8)) {
		fprintf(stderr, "decode parameters incomplete or unsupported shuffle\n");
		return -1;
	}
	return 0;
}

// ---- handler walks --------------------------------------------------------------------------
//
// Each GPR is tracked as unknown, a constant, or "operand pointer at handler entry + offset".
// The opcode index register starts as the handler's own index, so "cmp index, imm" folds.

enum value_kind { V_UNKNOWN, V_CONST, V_OPERAND, V_SECOND_HALF };

struct reg_value {
	enum value_kind kind;
	int64_t value;
};

struct path_state {
	struct reg_value reg[16];
	int max_buffer;            // furthest decoded-operand byte read on this path
	int next_decoded;          // past the key0 decode: the buffer now holds the next instruction
	int second_pending;        // key1 was decoded; a following VMOVQ can capture its value
	int second_used;           // bytes of the second decoded half actually consumed (4 or 8)
	int flags_known;           // flags come from comparing two known values
	int64_t flags_lhs, flags_rhs;
};

struct walk {
	const struct image *img;
	const struct vm *vm;
	cs_insn *insn;
	uint64_t *seen;
	size_t seen_size;
	int budget;
	int results[MAX_RESULTS];  // lengths from detected fetches of the next instruction
	int nresults;
	int fallback;              // decoded-buffer extent, used only when no path fetches
	int second_key;            // a path decodes bytes 8..15 but never reaches a known next fetch
	int second_used;           // maximum second-half consumption over all paths
	int exhausted;
};

enum lookahead_kind { LOOK_KEY0, LOOK_SCRAMBLE };

static const int VOLATILE_GPRS[] = {0, 2, 3, 8, 9, 10, 11}; // rax rcx rdx r8-r11
#define RSP_FAMILY 7

// Loop guard: paths may share code with different register state, so each pc may be visited a
// few times before a path is cut. seen[] holds pc in even slots and its visit count in odd slots.
static int visit_limit_hit(struct walk *w, uint64_t pc) {
	size_t slots = w->seen_size / 2;
	size_t at = (size_t)((pc >> 2) & (slots - 1));
	for (size_t n = 0; n < slots; n++, at = (at + 1) & (slots - 1)) {
		if (w->seen[2 * at] == pc) {
			return ++w->seen[2 * at + 1] > MAX_VISITS;
		}
		if (!w->seen[2 * at]) {
			w->seen[2 * at] = pc;
			w->seen[2 * at + 1] = 1;
			return 0;
		}
	}
	return 1;
}

static void add_result(struct walk *w, int64_t length) {
	if (length < 0 || length > VM_MAX_OPERAND) {
		return;
	}
	for (int i = 0; i < w->nresults; i++) {
		if (w->results[i] == length) {
			return;
		}
	}
	if (w->nresults < MAX_RESULTS) {
		w->results[w->nresults++] = (int)length;
	}
}

static void end_path(struct walk *w, const struct path_state *st) {
	if (st->max_buffer > w->fallback) {
		w->fallback = st->max_buffer;
	}
	if (st->second_used > w->second_used) {
		w->second_used = st->second_used;
	}
}

// Within a few instructions (following unconditional jumps), is there the key0 xor or the
// opcode scramble multiply?
static int followed_by(const struct image *img, const struct vm *vm, uint64_t pc, enum lookahead_kind kind) {
	cs_insn *next = cs_malloc(cs);
	int found = 0;
	for (int i = 0; i < LOOKAHEAD && !found && disasm(img, pc, next); i++) {
		const cs_x86 *x = x86(next);
		const cs_x86_op *rip = rip_operand(next);
		if (kind == LOOK_KEY0) {
			found = next->id == X86_INS_VPXOR && rip && rip_target(next, rip) == vm->key0_addr;
		} else {
			found = next->id == X86_INS_IMUL && x->op_count == 3 && x->operands[2].type == X86_OP_IMM &&
			        (uint32_t)x->operands[2].imm == vm->scramble;
		}
		if (next->id == X86_INS_JMP && x->operands[0].type == X86_OP_IMM) {
			pc = (uint64_t)x->operands[0].imm;
			continue;
		}
		pc += next->size;
	}
	cs_free(next, 1);
	return found;
}

// Value of a register or immediate operand.
static struct reg_value operand_value(const struct path_state *st, const cs_x86_op *op) {
	struct reg_value unknown = {V_UNKNOWN, 0};
	if (op->type == X86_OP_IMM) {
		return (struct reg_value){V_CONST, op->imm};
	}
	if (op->type != X86_OP_REG || gpr(op->reg) < 0) {
		return unknown;
	}
	return st->reg[gpr(op->reg)];
}

// a + b*scale, keeping "operand pointer + offset" when exactly one side is the pointer.
static struct reg_value combine(struct reg_value a, struct reg_value b, int64_t scale) {
	struct reg_value unknown = {V_UNKNOWN, 0};
	if (a.kind == V_UNKNOWN || b.kind == V_UNKNOWN || a.kind == V_SECOND_HALF || b.kind == V_SECOND_HALF) {
		return unknown;
	}
	if (b.kind == V_OPERAND && (scale != 1 || a.kind == V_OPERAND)) {
		return unknown;
	}
	enum value_kind kind = (a.kind == V_OPERAND || b.kind == V_OPERAND) ? V_OPERAND : V_CONST;
	return (struct reg_value){kind, a.value + b.value * scale};
}

static struct reg_value lea_value(const struct path_state *st, const cs_x86_op *m) {
	struct reg_value unknown = {V_UNKNOWN, 0};
	if (m->mem.base == X86_REG_RIP) {
		return unknown;
	}
	struct reg_value base = {V_CONST, 0}, index = {V_CONST, 0};
	if (m->mem.base != X86_REG_INVALID) {
		base = gpr(m->mem.base) >= 0 ? st->reg[gpr(m->mem.base)] : unknown;
	}
	if (m->mem.index != X86_REG_INVALID) {
		index = gpr(m->mem.index) >= 0 ? st->reg[gpr(m->mem.index)] : unknown;
	}
	struct reg_value v = combine(base, index, m->mem.scale);
	v.value += m->mem.disp;
	return v;
}

// New value of the destination register, if this instruction is one we model.
static int model_write(const struct path_state *st, const cs_insn *insn, struct reg_value *out) {
	const cs_x86 *x = x86(insn);
	struct reg_value unknown = {V_UNKNOWN, 0};
	int d = op_reg(insn, 0);
	if (d < 0 || x->op_count < 1) {
		return 0;
	}
	struct reg_value cur = st->reg[d];
	const cs_x86_op *src = x->op_count >= 2 ? &x->operands[1] : NULL;
	int narrow = x->operands[0].size < 8;
	switch (insn->id) {
	case X86_INS_MOV: case X86_INS_MOVZX: case X86_INS_MOVSX: case X86_INS_MOVSXD:
		*out = src ? operand_value(st, src) : unknown;
		if (out->kind == V_SECOND_HALF) {
			// value is the number of meaningful bytes left after this copy/truncation.
			out->value = out->value < (int64_t)x->operands[0].size ? out->value : (int64_t)x->operands[0].size;
		}
		if (narrow && out->kind == V_OPERAND) {
			*out = unknown; // a truncated pointer is no longer the operand pointer
		}
		return 1;
	case X86_INS_XOR: case X86_INS_SUB:
		if (src && op_reg(insn, 1) == d) {
			*out = (struct reg_value){V_CONST, 0};
			return 1;
		}
		if (insn->id == X86_INS_XOR) {
			return 0;
		}
		*out = src ? combine(cur, operand_value(st, src), -1) : unknown;
		return 1;
	case X86_INS_ADD:
		if (!src) {
			return 0;
		}
		*out = operand_value(st, src).kind == V_OPERAND ? combine(operand_value(st, src), cur, 1)
		                                                : combine(cur, operand_value(st, src), 1);
		return 1;
	case X86_INS_INC: case X86_INS_DEC:
		*out = cur;
		if (cur.kind != V_UNKNOWN) {
			out->value += insn->id == X86_INS_INC ? 1 : -1;
		}
		return 1;
	case X86_INS_LEA:
		*out = src ? lea_value(st, src) : unknown;
		if (narrow && out->kind == V_OPERAND) {
			*out = unknown;
		}
		return 1;
	default:
		break;
	}
	enum cond cc = jcc_cond(insn->id);
	if (cc == C_NONE || is_cond_jump(insn->id)) {
		return 0;
	}
	if (!st->flags_known) {
		*out = unknown;
		return 1;
	}
	int take = eval_cond(cc, st->flags_lhs, st->flags_rhs);
	if (is_setcc(insn->id)) {
		*out = cur.kind == V_CONST ? (struct reg_value){V_CONST, (cur.value & ~0xFFll) | take} : unknown;
	} else {
		*out = take && src ? operand_value(st, src) : cur; // cmovcc
	}
	return 1;
}

static void update_flags(struct path_state *st, const cs_insn *insn) {
	const cs_x86 *x = x86(insn);
	if ((insn->id == X86_INS_CMP || insn->id == X86_INS_TEST) && x->op_count == 2) {
		struct reg_value a = operand_value(st, &x->operands[0]);
		struct reg_value b = operand_value(st, &x->operands[1]);
		st->flags_known = a.kind == V_CONST && b.kind == V_CONST;
		st->flags_lhs = insn->id == X86_INS_TEST ? (a.value & b.value) : a.value;
		st->flags_rhs = insn->id == X86_INS_TEST ? 0 : b.value;
		return;
	}
	cs_regs rd, wr;
	uint8_t nrd, nwr;
	if (cs_regs_access(cs, insn, rd, &nrd, wr, &nwr) != CS_ERR_OK) {
		st->flags_known = 0;
		return;
	}
	for (int i = 0; i < nwr; i++) {
		if (wr[i] == X86_REG_EFLAGS) {
			st->flags_known = 0;
		}
	}
}

static void track_instruction(struct path_state *st, const cs_insn *insn) {
	struct reg_value v;
	const cs_x86 *x = x86(insn);
	for (int i = 0; i < x->op_count; i++) {
		if (x->operands[i].type != X86_OP_REG || gpr(x->operands[i].reg) < 0 ||
		    !(x->operands[i].access & CS_AC_READ)) {
			continue; // only reads consume the value; writes just overwrite the register
		}
		struct reg_value value = st->reg[gpr(x->operands[i].reg)];
		if (value.kind == V_SECOND_HALF && insn->id != X86_INS_MOV && insn->id != X86_INS_VMOVQ) {
			st->second_used = value.value > st->second_used ? (int)value.value : st->second_used;
		}
	}
	int d = op_reg(insn, 0);
	int modeled = model_write(st, insn, &v);
	if (modeled && v.kind == V_SECOND_HALF && d >= 0 && st->reg[d].kind == V_SECOND_HALF &&
	    x->operands[0].size < 8 && x->operands[0].size < (uint8_t)st->reg[d].value) {
		// Truncating the second decoded half proves that only the low bytes are consumed.
		st->second_used = (int)x->operands[0].size > st->second_used ? (int)x->operands[0].size : st->second_used;
	}
	if (insn->id == X86_INS_CDQE) {
		// rax = sign-extended eax; a known constant stays known.
		struct reg_value rax = st->reg[0];
		modeled = 1;
		d = 0;
		v = rax.kind == V_CONST ? (struct reg_value){V_CONST, (int32_t)rax.value} : (struct reg_value){V_UNKNOWN, 0};
	}
	for (int f = 0; f < 16; f++) {
		if (f != RSP_FAMILY && writes_gpr(insn, f) && !(modeled && f == d)) {
			st->reg[f] = (struct reg_value){V_UNKNOWN, 0};
		}
	}
	if (insn->id == X86_INS_CALL) {
		for (size_t i = 0; i < sizeof(VOLATILE_GPRS) / sizeof(*VOLATILE_GPRS); i++) {
			st->reg[VOLATILE_GPRS[i]] = (struct reg_value){V_UNKNOWN, 0};
		}
	}
	if (modeled) {
		st->reg[d] = v;
	}
	update_flags(st, insn);
}

// capstone 5.0.7 marks VMOVQ stores as reads. Use instruction direction as well as access flags.
static int is_move_store(const cs_insn *insn, int operand) {
	if (operand != 0 || x86(insn)->operands[0].type != X86_OP_MEM) {
		return 0;
	}
	switch (insn->id) {
	case X86_INS_MOV: case X86_INS_MOVQ: case X86_INS_MOVD: case X86_INS_MOVSD: case X86_INS_MOVSS:
	case X86_INS_MOVAPS: case X86_INS_MOVAPD: case X86_INS_MOVUPS: case X86_INS_MOVUPD:
	case X86_INS_MOVDQA: case X86_INS_MOVDQU:
	case X86_INS_VMOVQ: case X86_INS_VMOVD: case X86_INS_VMOVSD: case X86_INS_VMOVSS:
	case X86_INS_VMOVAPS: case X86_INS_VMOVAPD: case X86_INS_VMOVUPS: case X86_INS_VMOVUPD:
	case X86_INS_VMOVDQA: case X86_INS_VMOVDQU:
		return 1;
	default:
		return 0;
	}
}

static int operand_is_read(const cs_insn *insn, int i) {
	const cs_x86_op *op = &x86(insn)->operands[i];
	return (op->access & CS_AC_READ) && !is_move_store(insn, i);
}

static void update_buffer(const struct vm *vm, struct path_state *st, const cs_insn *insn) {
	const cs_x86 *x = x86(insn);
	const cs_x86_op *rip = rip_operand(insn);
	if (insn->id == X86_INS_VPXOR && rip && rip_target(insn, rip) == vm->key0_addr) {
		st->next_decoded = 1;
	}
	if (st->next_decoded || insn->id == X86_INS_PREFETCHT0 || insn->id == X86_INS_PREFETCHT1 ||
	    insn->id == X86_INS_PREFETCHT2 || insn->id == X86_INS_PREFETCHNTA || insn->id == X86_INS_PREFETCHW) {
		return; // prefetches are cache hints, not operand reads
	}
	for (int i = 0; i < x->op_count; i++) {
		const cs_x86_op *op = &x->operands[i];
		if (op->type != X86_OP_MEM || op->mem.base != X86_REG_RSP || !operand_is_read(insn, i)) {
			continue;
		}
		int64_t end = op->mem.disp + (int64_t)op->size - vm->buffer;
		if (op->mem.disp >= vm->buffer && end <= VM_MAX_OPERAND && end > st->max_buffer) {
			st->max_buffer = (int)end;
		}
	}
}

// If insn reads the next instruction from the operand stream, record the implied length.
static int detect_fetch(struct walk *w, const struct path_state *st, const cs_insn *insn) {
	const cs_x86 *x = x86(insn);
	for (int i = 0; i < x->op_count; i++) {
		const cs_x86_op *op = &x->operands[i];
		int b = gpr(op->mem.base);
		if (insn->id == X86_INS_LEA || op->type != X86_OP_MEM || b < 0 || op->mem.index != X86_REG_INVALID ||
		    !operand_is_read(insn, i) || st->reg[b].kind != V_OPERAND) {
			continue;
		}
		int64_t at = st->reg[b].value + op->mem.disp;
		uint64_t next = insn->address + insn->size;
		if (insn->id == X86_INS_MOVZX && op->size == 2 && followed_by(w->img, w->vm, next, LOOK_SCRAMBLE)) {
			add_result(w, at);          // opcode word of the next instruction
			return 1;
		}
		if (followed_by(w->img, w->vm, next, LOOK_KEY0)) {
			add_result(w, at - 2);      // operands of the next instruction
			return 1;
		}
	}
	return 0;
}

static int is_runtime_cmov(const struct path_state *st, const cs_insn *insn) {
	enum cond cc = jcc_cond(insn->id);
	return cc != C_NONE && !is_cond_jump(insn->id) && !is_setcc(insn->id) && !st->flags_known &&
	       x86(insn)->op_count == 2 && op_reg(insn, 0) >= 0;
}

static void walk_path(struct walk *w, struct path_state st, uint64_t pc, int opcode_index) {
	while (w->budget-- > 0) {
		if (pc == w->vm->jmp || !in_text(w->img, pc) || visit_limit_hit(w, pc) || !disasm(w->img, pc, w->insn)) {
			end_path(w, &st);
			return;
		}
		cs_insn *insn = w->insn;
		const cs_x86 *x = x86(insn);
		if (opcode_index == debug_op) {
			fprintf(stderr, "op %d 0x%llx: %s %s\n", opcode_index, (unsigned long long)pc,
			        insn->mnemonic, insn->op_str);
		}
		if (detect_fetch(w, &st, insn)) {
			return;
		}
		update_buffer(w->vm, &st, insn);
		const cs_x86_op *rip = rip_operand(insn);
		if (insn->id == X86_INS_VPXOR && rip && rip_target(insn, rip) == w->vm->key1_addr) {
			w->second_key = 1;
		}
		if (is_runtime_cmov(&st, insn)) {
			// Flags depend on runtime data: follow both the moved and the unchanged value.
			int d = op_reg(insn, 0);
			struct reg_value unchanged = st.reg[d], src = operand_value(&st, &x->operands[1]);
			track_instruction(&st, insn);
			struct path_state moved = st;
			moved.reg[d] = src;
			st.reg[d] = unchanged;
			uint64_t next = pc + insn->size;
			walk_path(w, moved, next, opcode_index);
			pc = next;
			continue;
		}
		track_instruction(&st, insn);
		if (insn->id == X86_INS_VPXOR && rip && rip_target(insn, rip) == w->vm->key1_addr) {
			st.second_pending = 1;
		} else if (st.second_pending && insn->id == X86_INS_VMOVQ && op_reg(insn, 0) >= 0 &&
		           x->operands[1].type == X86_OP_REG && x->operands[1].reg == X86_REG_XMM0) {
			st.reg[op_reg(insn, 0)] = (struct reg_value){V_SECOND_HALF, 8};
			st.second_pending = 0;
		}
		if (insn->id == X86_INS_JMP && x->operands[0].type == X86_OP_IMM) {
			pc = (uint64_t)x->operands[0].imm;
			continue;
		}
		if (is_cond_jump(insn->id) && x->operands[0].type == X86_OP_IMM) {
			uint64_t target = (uint64_t)x->operands[0].imm;
			uint64_t fall = pc + insn->size;
			if (st.flags_known) {
				pc = eval_cond(jcc_cond(insn->id), st.flags_lhs, st.flags_rhs) ? target : fall;
				continue;
			}
			walk_path(w, st, target, opcode_index); // insn is reused; fall is saved above
			pc = fall;
			continue;
		}
		if (insn->id == X86_INS_JMP || insn->id == X86_INS_RET || insn->id == X86_INS_RETF ||
		    insn->id == X86_INS_INT3 || insn->id == X86_INS_UD2) {
			end_path(w, &st);
			return;
		}
		pc += insn->size;
	}
	w->exhausted = 1;
}

// Operand length of one opcode. *method: 'f' fetch found, 'b' decoded-buffer extent, '?' failed.
static int handler_length(const struct image *img, const struct vm *vm, int index, uint64_t *seen,
                          size_t seen_size, cs_insn *insn, char *method) {
	struct walk w = {.img = img, .vm = vm, .insn = insn, .seen = seen, .seen_size = seen_size,
	                 .budget = WALK_BUDGET};
	memset(seen, 0, seen_size * sizeof(*seen));
	struct path_state st = {0};
	st.reg[gpr(vm->operand_reg)] = (struct reg_value){V_OPERAND, 0};
	st.reg[gpr(vm->index_reg)] = (struct reg_value){V_CONST, index};
	walk_path(&w, st, vm->handler[index], index);
	if (w.nresults == 1 && !w.exhausted) {
		*method = 'f';
		return w.results[0];
	}
	if (w.nresults == 0 && !w.exhausted && w.second_key && w.second_used) {
		*method = 's'; // length includes the consumed bytes of the second decoded half
		return 8 + w.second_used;
	}
	if (w.nresults == 0 && !w.exhausted && !w.second_key) {
		*method = 'b';
		return w.fallback;
	}
	if (w.nresults == 0 && !w.exhausted && w.second_key) {
		fprintf(stderr, "op %d: second operand half decoded but next fetch is data-dependent; length unresolved\n",
		        index);
	}
	*method = '?';
	fprintf(stderr, "op %d: %d candidate lengths%s:", index, w.nresults, w.exhausted ? " (budget hit)" : "");
	for (int i = 0; i < w.nresults; i++) {
		fprintf(stderr, " %d", w.results[i]);
	}
	fprintf(stderr, "\n");
	return -1;
}

// Find the second key and the native-call handler with short straight-line handler scans.
static void scan_handlers(const struct image *img, struct vm *vm, int *native_index, uint64_t *native_base) {
	cs_insn *insn = cs_malloc(cs);
	*native_index = -1;
	*native_base = 0;
	for (int i = 0; i < vm->cases; i++) {
		uint64_t pc = vm->handler[i], add_global = 0;
		int add_family = -1;
		for (int n = 0; n < 250 && disasm(img, pc, insn); n++) {
			const cs_x86_op *rip = rip_operand(insn);
			if (rip && insn->id == X86_INS_VPXOR) {
				uint64_t at = rip_target(insn, rip);
				const uint8_t *p = va_ptr(img, at, 16);
				if (at != vm->key0_addr && p && p[0] && !rd64(p + 8)) {
					vm->key1_addr = at;
				}
			}
			if (rip && insn->id == X86_INS_ADD && op_reg(insn, 0) >= 0) {
				add_family = op_reg(insn, 0);
				add_global = rip_target(insn, rip);
			}
			if (insn->id == X86_INS_CALL && x86(insn)->operands[0].type == X86_OP_REG &&
			    add_family >= 0 && op_reg(insn, 0) == add_family && *native_index < 0) {
				*native_index = i;
				*native_base = add_global;
			}
			if (insn->id == X86_INS_RET || (insn->id == X86_INS_JMP &&
			    x86(insn)->operands[0].type != X86_OP_IMM)) {
				break;
			}
			if (insn->id == X86_INS_JMP && x86(insn)->operands[0].type == X86_OP_IMM) {
				pc = (uint64_t)x86(insn)->operands[0].imm;
				continue;
			}
			pc += insn->size;
		}
	}
	cs_free(insn, 1);
}

static void find_rip_writers(const struct image *img, uint64_t global) {
	const uint8_t *t = img->data + img->text->raw;
	size_t n = img->text->rawsize;
	uint64_t text_va = img->base + img->text->va;
	cs_insn *insn = cs_malloc(cs);
	printf("native base writers:\n");
	for (size_t i = 0; i + 7 <= n; i++) {
		if ((t[i] != 0x48 && t[i] != 0x4C) || t[i + 1] != 0x89 || (t[i + 2] & 0xC7) != 0x05) {
			continue;
		}
		int32_t disp;
		memcpy(&disp, t + i + 3, 4);
		if (text_va + i + 7 + disp != global) {
			continue;
		}
		uint64_t va = text_va + i;
		if (disasm(img, va, insn)) {
			printf("  0x%llx in 0x%llx: %s %s\n", (unsigned long long)va,
			       (unsigned long long)func_start(img, va), insn->mnemonic, insn->op_str);
		}
	}
	cs_free(insn, 1);
}

static void find_loader(const struct image *img, uint32_t type) {
	const uint8_t *t = img->data + img->text->raw;
	size_t n = img->text->rawsize;
	uint64_t text_va = img->base + img->text->va;
	for (size_t i = 0; i + 6 <= n; i++) {
		if (t[i] != 0x66 || t[i + 1] != 0x83 || (t[i + 2] & 0xC0) != 0x40 ||
		    ((t[i + 2] >> 3) & 7) != 7 || t[i + 3] != 0x18) {
			continue;
		}
		if ((t[i + 4] | t[i + 5] << 8) != (int)type) {
			continue;
		}
		printf("script loader type check: 0x%llx in 0x%llx\n", (unsigned long long)(text_va + i),
		       (unsigned long long)func_start(img, text_va + i));
	}
}

static int write_config(const char *path, const struct image *img, const struct vm *vm,
                        uint32_t type, const uint8_t magic[8], const int *lens,
                        int native_index, uint64_t native_base) {
	FILE *f = fopen(path, "w");
	if (!f) {
		perror(path);
		return -1;
	}
	const uint8_t *k0 = va_ptr(img, vm->key0_addr, 8);
	const uint8_t *k1 = va_ptr(img, vm->key1_addr, 8);
	if (!k0 || !k1) {
		fprintf(stderr, "key bytes not readable\n");
		fclose(f);
		return -1;
	}
	fprintf(f, "# generated by vmfind; addresses are informational\n");
	fprintf(f, "scramble 0x%x\ncases %d\nmul 0x%x\nkey ", vm->scramble, vm->cases, vm->mul);
	for (int i = 0; i < 8; i++) fprintf(f, "%02x", k0[i]);
	for (int i = 0; i < 8; i++) fprintf(f, "%02x", k1[i]);
	fprintf(f, "\nscript_type 0x%x\nscript_magic ", type);
	for (int i = 0; i < 8; i++) fprintf(f, "%02x", magic[i]);
	fprintf(f, "\nnative_opcode %d\n", native_index);
	fprintf(f, "vm_func 0x%llx\ndispatch_jmp 0x%llx\nhandler_table 0x%llx\n",
	        (unsigned long long)vm->func, (unsigned long long)vm->jmp, (unsigned long long)vm->table);
	fprintf(f, "operand_reg %d\nindex_reg %d\noperand_buffer_rsp 0x%llx\n",
	        vm->operand_reg, vm->index_reg, (unsigned long long)vm->buffer);
	fprintf(f, "native_base_global 0x%llx\n", (unsigned long long)native_base);
	for (int i = 0; i < vm->cases; i++) {
		fprintf(f, "len %d %d\n", i, lens[i]);
	}
	fclose(f);
	return 0;
}

static void compare_reference(const char *path, const struct vm *vm, const int *lens) {
	FILE *f = fopen(path, "r");
	if (!f) {
		perror(path);
		return;
	}
	char line[256];
	int checked = 0, mismatch = 0;
	fgets(line, sizeof(line), f);
	while (fgets(line, sizeof(line), f)) {
		int idx, want;
		if (sscanf(line, "%d\t%*s\t%d", &idx, &want) != 2 || idx < 0 || idx >= vm->cases) {
			continue;
		}
		checked++;
		if (lens[idx] != want) {
			printf("length mismatch op %d: found %d reference %d\n", idx, lens[idx], want);
			mismatch++;
		}
	}
	fclose(f);
	printf("reference comparison: %d checked, %d mismatches\n", checked, mismatch);
}

int main(int argc, char **argv) {
	if (argc < 4) {
		fprintf(stderr, "usage: %s <exe> <sample_script.bin> <out_vm.cfg> [reference_lengths.tsv]\n", argv[0]);
		return 2;
	}
	struct image img = {0};
	struct vm vm = {.operand_reg = X86_REG_INVALID, .buffer = INT64_MIN};
	if (getenv("VMFIND_DEBUG_OP")) {
		debug_op = atoi(getenv("VMFIND_DEBUG_OP"));
	}
	if (load_image(argv[1], &img) != 0) {
		return 1;
	}
	uint8_t header[0x24];
	FILE *sample = fopen(argv[2], "rb");
	if (!sample || fread(header, 1, sizeof(header), sample) != sizeof(header)) {
		fprintf(stderr, "%s: cannot read script header\n", argv[2]);
		return 1;
	}
	fclose(sample);
	uint32_t type = rd32(header + 0x18);
	const uint8_t *magic = header + 0x1C;
	if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) {
		fprintf(stderr, "capstone init failed\n");
		return 1;
	}
	cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
	if (find_dispatch(&img, &vm) != 0) {
		fprintf(stderr, "no script dispatch found\n");
		return 1;
	}
	printf("VM 0x%llx, dispatch 0x%llx, table 0x%llx, %d cases, scramble 0x%x\n",
	       (unsigned long long)vm.func, (unsigned long long)vm.jmp, (unsigned long long)vm.table,
	       vm.cases, vm.scramble);
	if (decode_parameters(&img, &vm) != 0) {
		return 1;
	}
	printf("mul 0x%x, key0 0x%llx, buffer rsp+0x%llx, operand reg %d, index reg %d\n",
	       vm.mul, (unsigned long long)vm.key0_addr, (unsigned long long)vm.buffer,
	       vm.operand_reg, vm.index_reg);
	int native_index;
	uint64_t native_base;
	scan_handlers(&img, &vm, &native_index, &native_base);
	printf("second key 0x%llx, native opcode %d, native base global 0x%llx\n",
	       (unsigned long long)vm.key1_addr, native_index, (unsigned long long)native_base);
	if (native_index < 0 || !vm.key1_addr) {
		fprintf(stderr, "native handler or second key not found\n");
		return 1;
	}
	size_t seen_size = 8192;
	uint64_t *seen = calloc(seen_size, sizeof(*seen));
	cs_insn *insn = cs_malloc(cs);
	int *lens = malloc(sizeof(*lens) * vm.cases);
	int by_fetch = 0, by_buffer = 0, by_second = 0, unresolved = 0;
	for (int i = 0; i < vm.cases; i++) {
		char method;
		lens[i] = handler_length(&img, &vm, i, seen, seen_size, insn, &method);
		by_fetch += method == 'f';
		by_buffer += method == 'b';
		by_second += method == 's';
		unresolved += method == '?';
	}
	printf("operand lengths: %d from next-instruction fetch, %d from decoded-buffer extent, %d from second-half use, %d unresolved\n",
	       by_fetch, by_buffer, by_second, unresolved);
	cs_free(insn, 1);
	free(seen);
	if (write_config(argv[3], &img, &vm, type, magic, lens, native_index, native_base) != 0) {
		return 1;
	}
	if (argc > 4) {
		compare_reference(argv[4], &vm, lens);
	}
	if (native_base) {
		find_rip_writers(&img, native_base);
	}
	find_loader(&img, type);
	cs_close(&cs);
	free(lens);
	free(img.data);
	return unresolved ? 1 : 0;
}

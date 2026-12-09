// scrdec: per-opcode lifting from the symbolic stack to expressions and statements.
// Semantics follow the VM handlers (see SCRIPT_VM.md and the research notes); offsets in
// field names are raw byte offsets from the pointer (object header included).
#include <string.h>

#include "scrdec_lift.h"

#define STAGE_LIB_HASH 0xb63fe7d7u   // script name hash of the library holding the mission base class
#define STAGE_CLASS_REL 0x97u        // mission base class (relative id), method 20 = go to stage
#define STAGE_METHOD 20
#define EVENTS_LIB_HASH 0xbab1b2fbu  // WorldEvents
#define END_CLASS_REL 0x28u          // controller class, method 13 = end mission (INFERRED)
#define END_METHOD 13

static const char *TYPE_NAMES[] = {"s8", "u8", "s16", "u16", "u32", "u64"};

static int slots_of(int bytes) { return (bytes + 7) / 8; }

static const char *wrapf(Lifter *L, const Val *v, int prec, int float_hint) {
	const char *s = render(L, *v, float_hint);
	return v->prec < prec ? afmt(L, "(%s)", s) : s;
}

static int impure2(const Val *a, const Val *b) { return (a->flags | b->flags) & V_IMPURE; }

static void binop(Lifter *L, const char *op, int prec, int fl) {
	Val b = pop(L), a = pop(L);
	push(L, mkval(afmt(L, "%s %s %s", wrapf(L, &a, prec, fl), op, wrapf(L, &b, prec + 1, fl)), prec,
	              impure2(&a, &b)));
}

static int is_zero_const(const Val *v) { return (v->flags & V_CONST) && v->c == 0; }

static void cmpop(Lifter *L, const char *op, const char *neg, int fl) {
	Val b = pop(L), a = pop(L);
	int eq = !strcmp(op, "=="), ne = !strcmp(op, "!=");
	if ((eq || ne) && a.neg && is_zero_const(&b)) {
		Val r = mkval(eq ? a.neg : a.s, P_EQ, a.flags & V_IMPURE);
		r.neg = eq ? a.s : a.neg;
		push(L, r);
		return;
	}
	const char *x = wrapf(L, &a, P_REL + 1, fl), *y = wrapf(L, &b, P_REL + 1, fl);
	int prec = op[0] == '=' || op[0] == '!' ? P_EQ : P_REL;
	Val r = mkval(afmt(L, "%s %s %s", x, op, y), prec, impure2(&a, &b));
	r.neg = afmt(L, "%s %s %s", x, neg, y);
	push(L, r);
}

static void call1(Lifter *L, const char *fn, int nargs, int fl) {
	Val *v = arena_alloc(&L->arena, sizeof(Val) * (size_t)nargs);
	pop_vals(L, nargs, v);
	int impure = 0;
	for (int i = 0; i < nargs; i++) {
		impure |= v[i].flags & V_IMPURE;
	}
	push(L, mkval(afmt(L, "%s(%s)", fn, render_list(L, v, nargs, fl)), P_POSTFIX, impure));
}

static void unop(Lifter *L, const char *op, int fl) {
	Val a = pop(L);
	push(L, mkval(afmt(L, "%s%s", op, wrapf(L, &a, P_UNARY, fl)), P_UNARY, a.flags & V_IMPURE));
}

static void cast(Lifter *L, const char *type, int fl) {
	Val a = pop(L);
	push(L, mkval(afmt(L, "(%s)%s", type, wrapf(L, &a, P_UNARY, fl)), P_UNARY, a.flags & V_IMPURE));
}

static void logical_not(Lifter *L, int to_bool) {
	Val a = pop(L);
	const char *s = wrapf(L, &a, P_UNARY, 0);
	Val r = to_bool ? mkval(afmt(L, "%s != 0", wrapf(L, &a, P_EQ + 1, 0)), P_EQ, a.flags & V_IMPURE)
	                : mkval(a.neg ? a.neg : afmt(L, "!%s", s), a.neg ? P_EQ : P_UNARY, a.flags & V_IMPURE);
	r.neg = to_bool ? afmt(L, "%s == 0", wrapf(L, &a, P_EQ + 1, 0)) : render(L, a, 0);
	push(L, r);
}

// ---- memory

// Field text: base->type_off, var.type_off for addresses of variables, the slot of a temporary.
static const char *field(Lifter *L, Val base, uint32_t off, const char *type) {
	if (base.flags & V_TMPADDR) {
		base = mkval(materialize(L, base.tmp), P_ATOM, V_ADDR);
	}
	if (base.flags & V_STATIC) {
		return static_name(L, base.tmp, (uint32_t)base.c + off, type);
	}
	if (base.flags & V_ADDR) {
		int whole = off == 0 && (!strcmp(type, "u64") || !strcmp(type, "ref"));
		return whole ? base.s : afmt(L, "%s.%s_%x", base.s, type, off);
	}
	return afmt(L, "%s->%s_%x", wrap(L, &base, P_POSTFIX), type, off);
}

static void load(Lifter *L, uint32_t off, const char *type) {
	Val base = pop(L);
	if ((base.flags & V_TMPADDR) && !L->tmps[base.tmp].materialized && off % 8 == 0 && !strcmp(type, "u64") &&
	    off / 8 < (uint32_t)L->tmps[base.tmp].nslots) {
		push(L, L->tmps[base.tmp].slot[off / 8]);
		return;
	}
	push(L, mkval(field(L, base, off, type), P_POSTFIX, V_IMPURE));
}

static int type_size(const char *type) {
	if (type[1] == '8') {
		return 1;
	}
	if (!strcmp(type, "s16") || !strcmp(type, "u16")) {
		return 2;
	}
	return !strcmp(type, "u32") ? 4 : 8;
}

// Stores into a stack temporary fold into its slot when they cover a whole (or zero) slot.
static int fold_tmp_store(Lifter *L, Val base, uint32_t off, int size, Val v) {
	if (!(base.flags & V_TMPADDR) || L->tmps[base.tmp].materialized || off % 8 ||
	    off / 8 >= (uint32_t)L->tmps[base.tmp].nslots) {
		return 0;
	}
	Val *slot = &L->tmps[base.tmp].slot[off / 8];
	int zero = (slot->flags & V_CONST) && slot->c == 0;
	if (size != 8 && !(size <= 4 && zero)) {
		return 0;
	}
	if (v.flags & V_IMPURE) {
		v = spill(L, v, 0);
	}
	*slot = v;
	return 1;
}

static void store_to(Lifter *L, Val base, uint32_t off, const char *type, Val v) {
	if (fold_tmp_store(L, base, off, type_size(type), v)) {
		return;
	}
	const char *target = field(L, base, off, type);
	spill_all(L, (base.flags & V_ADDR) ? base.s : NULL);
	emit(L, 0, afmt(L, "%s = %s;", target, render(L, v, 0)));
}

static void store(Lifter *L, uint32_t off, const char *type) {
	Val v = pop(L), base = pop(L);
	store_to(L, base, off, type, v);
}

// Stores `n` slots (a struct or several values) below the pointer.
static void store_block(Lifter *L, uint32_t off, int nslots, const char *what) {
	Val *v = arena_alloc(&L->arena, sizeof(Val) * (size_t)(nslots + 1));
	pop_vals(L, nslots, v);
	Val base = pop(L);
	if (nslots == 1 && fold_tmp_store(L, base, off, 8, v[0])) {
		return;
	}
	const char *target = field(L, base, off, what);
	spill_all(L, (base.flags & V_ADDR) ? base.s : NULL);
	emit(L, 0, afmt(L, "%s = {%s};", target, render_list(L, v, nslots, 0)));
}

static void load_block(Lifter *L, uint32_t off, int bytes) {
	Val base = pop(L);
	push_group(L, field(L, base, off, afmt(L, "blk%d", bytes)), P_POSTFIX, slots_of(bytes), 1);
}

// Field `off` (bytes, size `type`) of the struct formed by the top `nslots` stack slots.
static void stack_field(Lifter *L, int nslots, int off, const char *type, int bytes) {
	Val *v = arena_alloc(&L->arena, sizeof(Val) * (size_t)(nslots + 1));
	pop_vals(L, nslots, v);
	if (off % 8 == 0 && off / 8 < nslots && bytes <= 8 && !strcmp(type, "u64")) {
		push(L, v[off / 8]);
		return;
	}
	const char *agg = nslots == 1 ? wrap(L, &v[0], P_POSTFIX) : afmt(L, "{%s}", render_list(L, v, nslots, 0));
	if (bytes > 8) {
		push_group(L, afmt(L, "%s.blk%d_%x", agg, bytes, off), P_POSTFIX, slots_of(bytes), 1);
		return;
	}
	push(L, mkval(afmt(L, "%s.%s_%x", agg, type, off), P_POSTFIX, V_IMPURE));
}

// ---- variables

static const char *var_name(Lifter *L, int is_arg, int n) {
	int *max = is_arg ? &L->max_arg : &L->max_local;
	if (n + 1 > *max) {
		*max = n + 1;
	}
	return afmt(L, "%s%d", is_arg ? "a" : "l", n);
}

static void push_var(Lifter *L, int is_arg, int n) { push(L, mkval(var_name(L, is_arg, n), P_ATOM, V_VAR)); }

static void pop_var(Lifter *L, int is_arg, int n) {
	Val v = pop(L);
	const char *name = var_name(L, is_arg, n);
	spill_all(L, name);
	emit(L, 0, afmt(L, "%s = %s;", name, render(L, v, 0)));
}

static void pop_vars(Lifter *L, int is_arg, int first, int n) {
	Val *v = arena_alloc(&L->arena, sizeof(Val) * (size_t)(n + 1));
	pop_vals(L, n, v);
	if (n > 1 && v[0].group && v[0].gidx == 0 && v[0].gsize == n && v[n - 1].group == v[0].group) {
		const char *names = var_name(L, is_arg, first);
		for (int k = 1; k < n; k++) {
			names = afmt(L, "%s, %s", names, var_name(L, is_arg, first + k));
		}
		spill_all(L, var_name(L, is_arg, first));
		emit(L, 0, afmt(L, "{%s} = %s;", names, v[0].s));
		return;
	}
	for (int k = 0; k < n; k++) {
		push(L, v[k]);
	}
	for (int k = n - 1; k >= 0; k--) {
		pop_var(L, is_arg, first + k);
	}
}

static void push_addr(Lifter *L, const char *name) { push(L, mkval(name, P_UNARY, V_ADDR)); }

static void incdec(Lifter *L, const char *target, const char *op) {
	spill_all(L, target);
	emit(L, 0, afmt(L, "%s%s;", target, op));
}

// ---- statics (by page) and the read-only table

static void push_static(Lifter *L, const uint8_t *o, const char *type) {
	push(L, mkval(static_name(L, o[0], o[1], type), P_ATOM, V_IMPURE));
}

static void push_static_addr(Lifter *L, int page, uint32_t off) {
	Val v = mkval(static_name(L, page, off, "u64"), P_UNARY, V_STATIC);
	v.tmp = page;
	v.c = off;
	push(L, v);
}

static void store_static(Lifter *L, int page, uint32_t off, const char *type) {
	Val v = pop(L);
	const char *name = static_name(L, page, off, type);
	spill_all(L, name);
	emit(L, 0, afmt(L, "%s = %s;", name, render(L, v, 0)));
}

static void store_static_block(Lifter *L, int page, uint32_t off, int bytes) {
	int n = slots_of(bytes);
	const char *list = pop_list(L, n, 0);
	const char *name = static_name(L, page, off, afmt(L, "blk%d", bytes));
	spill_all(L, name);
	emit(L, 0, afmt(L, "%s = {%s};", name, list));
}

static const char *table_name(Lifter *L, int page, uint32_t off, const char *type) {
	const Program *p = &g_progs[L->f->prog];
	int tp = page == 0 ? L->f->prog : (page < (int)p->npages ? p->pages[page].prog : -1);
	return afmt(L, "%s::tbl_%s_%x", tp >= 0 ? prog_ident(tp) : "unknown_page", type, off);
}

// ---- calls

static void finish_call(Lifter *L, const char *text, int nret) {
	if (nret == 0) {
		spill_all(L, NULL);
		emit(L, 0, afmt(L, "%s;", text));
		return;
	}
	push_group(L, text, P_POSTFIX, nret, 1);
}

static void lift_direct_call(Lifter *L, const Insn *in, const Effect *e) {
	uint32_t off = in->op == OP_CALL_PTR32 ? rd32(in->o + 1) : rd16(in->o + 1);
	const char *args = pop_list(L, e->pops, 0);
	finish_call(L, afmt(L, "%s(%s)", func_ref_name(L, in->o[0], off), args), e->pushes);
}

static void note_cutscene_request(Lifter *L, const Val *args, int n) {
	L->info->cutscene_requests++;
	if (n > 0 && (args[0].flags & V_CONST) && L->info->nhashes < (int)(sizeof(L->info->hashes) / 4)) {
		uint32_t h = (uint32_t)args[0].c;
		for (int i = 0; i < L->info->nhashes; i++) {
			if (L->info->hashes[i] == h) {
				return;
			}
		}
		L->info->hashes[L->info->nhashes++] = h;
	}
}

static void note_constant(Lifter *L, uint32_t h) {
	ScriptInfo *in = L->info;
	if (h < 0x10000 || !hash_name(h) || in->nnames >= (int)(sizeof(in->names) / sizeof(in->names[0]))) {
		return;
	}
	for (int i = 0; i < in->nnames; i++) {
		if (in->names[i] == h) {
			return;
		}
	}
	in->names[in->nnames++] = h;
}

static void lift_native(Lifter *L, const Insn *in) {
	uint32_t rva = rd32(in->o);
	int argc = in->o[4];
	Val *v = arena_alloc(&L->arena, sizeof(Val) * (size_t)(argc + 1));
	pop_vals(L, argc, v);
	if (rva == OP_CUTSCENE_REQUEST_RVA) {
		note_cutscene_request(L, v, argc);
	}
	const char *name = native_name(rva);
	const char *fn = name ? name : afmt(L, "native_%08x", rva);
	finish_call(L, afmt(L, "%s(%s)", fn, render_list(L, v, argc, 0)), in->o[5]);
}

// Comment naming the statically resolved script function of a method call, if any.
static const char *method_target(Lifter *L, uint32_t id, int slot) {
	uint64_t t;
	int tprog;
	if ((id & 0x80000000u) || class_method_target(L->f->prog, id, slot, &t, &tprog) != 0 || !t || t == ~0ull) {
		return "";
	}
	int page = (int)(t >> 32 & 0xFF);
	if (page == 0xFF) {
		return afmt(L, " /*E%u.m%u*/", (unsigned)(t >> 8 & 0xFF), (unsigned)(t & 0xFF));
	}
	const Program *cp = &g_progs[tprog];
	int fp = page == 0 ? tprog : (page < (int)cp->npages ? cp->pages[page].prog : -1);
	if (fp == L->f->prog) {
		return afmt(L, " /*-> func_%05x*/", (uint32_t)t);
	}
	return afmt(L, " /*-> %s::func_%05x*/", prog_ident(fp), (uint32_t)t);
}

static void note_mission_call(Lifter *L, uint32_t id, int slot) {
	const Program *p = &g_progs[L->f->prog];
	int page = page_of_id(p, id);
	if (page <= 0) {
		return;
	}
	uint32_t lib = p->pages[page].name_hash, rel = id - p->pages[page].first_id;
	L->info->stage_calls += lib == STAGE_LIB_HASH && rel == STAGE_CLASS_REL && slot == STAGE_METHOD;
	L->info->end_calls += lib == EVENTS_LIB_HASH && rel == END_CLASS_REL && slot == END_METHOD;
}

static void lift_vcall(Lifter *L, const Insn *in, const Effect *e) {
	uint32_t id;
	int slot;
	switch (in->op) {
	case 135: id = rd32(in->o + 1); slot = in->o[5]; break;
	case 136: id = rd16(in->o + 1); slot = in->o[3]; break;
	case 137: id = in->o[1] | 0x80000000u; slot = in->o[2]; break;
	default: id = rd32(in->o + 1); slot = rd16(in->o + 5); break;
	}
	note_mission_call(L, id, slot);
	int nargs = e->pops;
	const char *args = nargs > 1 ? pop_list(L, nargs - 1, 0) : "";
	Val recv = nargs > 0 ? pop(L) : mkval("__no_receiver", P_ATOM, 0);
	const char *text = afmt(L, "%s->%s_m%d(%s)%s", wrap(L, &recv, P_POSTFIX), class_name(L, id), slot, args,
	                        method_target(L, id, slot));
	finish_call(L, text, e->pushes);
}

static const char *engine_fn(Lifter *L, int type, int method) {
	int argc, retc;
	uint32_t rt, nh;
	const char *n = engine_method(type, method, &argc, &retc, &rt, &nh) == 0 ? hash_name(nh) : NULL;
	return n ? afmt(L, "E%d_%s", type, n) : afmt(L, "E%d_m%d", type, method);
}

static void lift_engine_call(Lifter *L, const Insn *in, const Effect *e) {
	const char *args = pop_list(L, e->pops, 0);
	finish_call(L, afmt(L, "%s(%s)", engine_fn(L, in->o[1], in->o[0]), args), e->pushes);
}

static void lift_engine_ctor(Lifter *L, const Insn *in, const Effect *e) {
	const char *args = pop_list(L, e->pops, 0);
	const char *fn = engine_fn(L, in->o[1], in->o[0]);
	push_group(L, afmt(L, "new %s(%s)", fn, args), P_UNARY, e->pushes, 1);
}

static void lift_new_object(Lifter *L, const Insn *in) {
	int n = in->o[4] ? in->o[4] - 1 : 0;
	Val *keep = arena_alloc(&L->arena, sizeof(Val) * (size_t)(n + 1));
	pop_vals(L, n, keep);
	const char *t = new_temp(L);
	spill_all(L, NULL);
	emit(L, 0, afmt(L, "%s = new %s();", t, class_name(L, rd32(in->o))));
	push(L, mkval(t, P_ATOM, V_VAR));
	push(L, mkval(t, P_ATOM, V_VAR));
	for (int k = 0; k < n; k++) {
		push(L, keep[k]);
	}
}

static void lift_new_tmp(Lifter *L, int nslots, int keep_n) {
	Val *keep = arena_alloc(&L->arena, sizeof(Val) * (size_t)(keep_n + 1));
	pop_vals(L, keep_n, keep);
	int t = new_tmp_struct(L, nslots);
	for (int k = 0; k < nslots; k++) {
		Val v = mkval(NULL, P_ATOM, V_TMPSLOT);
		v.tmp = t;
		v.tslot = k;
		push(L, v);
	}
	Val a = mkval(NULL, P_UNARY, V_TMPADDR);
	a.tmp = t;
	push(L, a);
	for (int k = 0; k < keep_n; k++) {
		push(L, keep[k]);
	}
}

// ---- conditional jumps: the condition under which the jump is taken, and its negation

typedef struct {
	const char *op, *neg;
	int fl;
} CmpJump;

static const CmpJump CMP_JUMPS[] = {
	[165 - 165] = {"==", "!=", 0}, [166 - 165] = {"==", "!=", 0}, [167 - 165] = {"==", "!=", 1},
	[168 - 165] = {"!=", "==", 1}, [169 - 165] = {"!=", "==", 0}, [170 - 165] = {"!=", "==", 0},
	[171 - 165] = {"!=", "==", 1}, [172 - 165] = {"!=", "==", 1}, [173 - 165] = {">", "<=", 0},
	[174 - 165] = {">", "<=", 0},  [175 - 165] = {">", "<=", 0},  [176 - 165] = {">", "<=", 0},
	[177 - 165] = {">", "<=", 1},  [178 - 165] = {">", "<=", 1},  [179 - 165] = {">=", "<", 0},
	[180 - 165] = {">=", "<", 0},  [181 - 165] = {">=", "<", 0},  [182 - 165] = {">=", "<", 0},
	[183 - 165] = {">=", "<", 1},  [184 - 165] = {">=", "<", 1},  [185 - 165] = {"<", ">=", 0},
	[186 - 165] = {"<", ">=", 0},  [187 - 165] = {"<", ">=", 0},  [188 - 165] = {"<", ">=", 0},
	[189 - 165] = {"<", ">=", 1},  [190 - 165] = {"<", ">=", 1},  [191 - 165] = {"<=", ">", 0},
	[192 - 165] = {"<=", ">", 0},  [193 - 165] = {"<=", ">", 0},  [194 - 165] = {"<=", ">", 0},
	[195 - 165] = {"<=", ">", 1},  [196 - 165] = {"<=", ">", 1},
};

static void lift_cond_jump(Lifter *L, const Insn *in) {
	BlockOut *b = &L->bo[L->cur];
	b->term_addr = in->pos;
	if (in->op <= 164) {
		Val v = pop(L);
		const char *pos = render(L, v, 0);
		const char *neg = v.neg ? v.neg : afmt(L, "!%s", wrap(L, &v, P_UNARY));
		int jump_if_zero = in->op <= 161;
		b->cond_taken = jump_if_zero ? neg : pos;
		b->cond_fall = jump_if_zero ? pos : neg;
		return;
	}
	const CmpJump *c = &CMP_JUMPS[in->op - 165];
	Val y = pop(L), x = pop(L);
	const char *xs = wrapf(L, &x, P_REL + 1, c->fl), *ys = wrapf(L, &y, P_REL + 1, c->fl);
	b->cond_taken = afmt(L, "%s %s %s", xs, c->op, ys);
	b->cond_fall = afmt(L, "%s %s %s", xs, c->neg, ys);
}

// ---- arithmetic, comparisons, conversions

typedef struct {
	const char *text; // operator, or function name when prec == 0
	int prec;         // 0 = function call style
	int nargs;
	int fl;           // operands are floats
	int cmp;          // comparison (with negation `neg`)
	const char *neg;
} ArithOp;

static const ArithOp ARITH[] = {
	[201 - 201] = {"==", P_EQ, 2, 0, 1, "!="},  [202 - 201] = {"==", P_EQ, 2, 0, 1, "!="},
	[203 - 201] = {"==", P_EQ, 2, 1, 1, "!="},  [204 - 201] = {"==", P_EQ, 2, 1, 1, "!="},
	[205 - 201] = {">", P_REL, 2, 0, 1, "<="},  [206 - 201] = {">", P_REL, 2, 0, 1, "<="},
	[207 - 201] = {">", P_REL, 2, 0, 1, "<="},  [208 - 201] = {">", P_REL, 2, 0, 1, "<="},
	[209 - 201] = {">", P_REL, 2, 1, 1, "<="},  [210 - 201] = {">", P_REL, 2, 1, 1, "<="},
	[211 - 201] = {"<", P_REL, 2, 0, 1, ">="},  [212 - 201] = {"<", P_REL, 2, 0, 1, ">="},
	[213 - 201] = {"<", P_REL, 2, 0, 1, ">="},  [214 - 201] = {"<", P_REL, 2, 0, 1, ">="},
	[215 - 201] = {"<", P_REL, 2, 1, 1, ">="},  [216 - 201] = {"<", P_REL, 2, 1, 1, ">="},
	[217 - 201] = {"!=", P_EQ, 2, 0, 1, "=="},  [218 - 201] = {"!=", P_EQ, 2, 0, 1, "=="},
	[219 - 201] = {"!=", P_EQ, 2, 1, 1, "=="},  [220 - 201] = {"!=", P_EQ, 2, 1, 1, "=="},
	[221 - 201] = {">=", P_REL, 2, 0, 1, "<"},  [222 - 201] = {">=", P_REL, 2, 0, 1, "<"},
	[223 - 201] = {">=", P_REL, 2, 0, 1, "<"},  [224 - 201] = {">=", P_REL, 2, 0, 1, "<"},
	[225 - 201] = {">=", P_REL, 2, 1, 1, "<"},  [226 - 201] = {">=", P_REL, 2, 1, 1, "<"},
	[227 - 201] = {"<=", P_REL, 2, 0, 1, ">"},  [228 - 201] = {"<=", P_REL, 2, 0, 1, ">"},
	[229 - 201] = {"<=", P_REL, 2, 0, 1, ">"},  [230 - 201] = {"<=", P_REL, 2, 0, 1, ">"},
	[231 - 201] = {"<=", P_REL, 2, 1, 1, ">"},  [232 - 201] = {"<=", P_REL, 2, 1, 1, ">"},
	[250 - 201] = {"+", P_ADD, 2, 0, 0, 0},     [251 - 201] = {"+", P_ADD, 2, 0, 0, 0},
	[252 - 201] = {"+", P_ADD, 2, 1, 0, 0},     [253 - 201] = {"+", P_ADD, 2, 1, 0, 0},
	[254 - 201] = {"-", P_ADD, 2, 0, 0, 0},     [255 - 201] = {"-", P_ADD, 2, 0, 0, 0},
	[256 - 201] = {"-", P_ADD, 2, 1, 0, 0},     [257 - 201] = {"-", P_ADD, 2, 1, 0, 0},
	[272 - 201] = {"*", P_MUL, 2, 0, 0, 0},     [273 - 201] = {"*", P_MUL, 2, 0, 0, 0},
	[274 - 201] = {"*", P_MUL, 2, 1, 0, 0},     [275 - 201] = {"*", P_MUL, 2, 1, 0, 0},
	[276 - 201] = {"/", P_MUL, 2, 0, 0, 0},     [277 - 201] = {"/", P_MUL, 2, 0, 0, 0},
	[278 - 201] = {"/", P_MUL, 2, 0, 0, 0},     [279 - 201] = {"/", P_MUL, 2, 0, 0, 0},
	[280 - 201] = {"/", P_MUL, 2, 1, 0, 0},     [281 - 201] = {"/", P_MUL, 2, 1, 0, 0},
	[282 - 201] = {"%", P_MUL, 2, 0, 0, 0},     [283 - 201] = {"%", P_MUL, 2, 0, 0, 0},
	[284 - 201] = {"%", P_MUL, 2, 0, 0, 0},     [285 - 201] = {"%", P_MUL, 2, 0, 0, 0},
	[286 - 201] = {"fmod", 0, 2, 1, 0, 0},      [287 - 201] = {"fmod", 0, 2, 1, 0, 0},
	[288 - 201] = {"&", P_BAND, 2, 0, 0, 0},    [289 - 201] = {"&", P_BAND, 2, 0, 0, 0},
	[290 - 201] = {"|", P_BOR, 2, 0, 0, 0},     [291 - 201] = {"|", P_BOR, 2, 0, 0, 0},
	[292 - 201] = {"^", P_BXOR, 2, 0, 0, 0},    [293 - 201] = {"^", P_BXOR, 2, 0, 0, 0},
	[294 - 201] = {"~", P_UNARY, 1, 0, 0, 0},   [295 - 201] = {"~", P_UNARY, 1, 0, 0, 0},
	[296 - 201] = {"<<", P_SHIFT, 2, 0, 0, 0},  [297 - 201] = {"<<", P_SHIFT, 2, 0, 0, 0},
	[298 - 201] = {">>", P_SHIFT, 2, 0, 0, 0},  [299 - 201] = {"shr_u32", 0, 2, 0, 0, 0},
	[300 - 201] = {">>", P_SHIFT, 2, 0, 0, 0},  [301 - 201] = {"shr_u64", 0, 2, 0, 0, 0},
	[302 - 201] = {"-", P_UNARY, 1, 0, 0, 0},   [303 - 201] = {"-", P_UNARY, 1, 0, 0, 0},
	[304 - 201] = {"-", P_UNARY, 1, 1, 0, 0},   [305 - 201] = {"-", P_UNARY, 1, 1, 0, 0},
	[306 - 201] = {"abs", 0, 1, 0, 0, 0},       [307 - 201] = {"abs", 0, 1, 0, 0, 0},
	[308 - 201] = {"fabs", 0, 1, 1, 0, 0},      [309 - 201] = {"sqrt", 0, 1, 1, 0, 0},
	[310 - 201] = {"square", 0, 1, 1, 0, 0},    [311 - 201] = {"ipow", 0, 2, 0, 0, 0},
	[312 - 201] = {"ipow", 0, 2, 0, 0, 0},      [313 - 201] = {"pow", 0, 2, 1, 0, 0},
	[314 - 201] = {"sin", 0, 1, 1, 0, 0},       [315 - 201] = {"asin", 0, 1, 1, 0, 0},
	[316 - 201] = {"cos", 0, 1, 1, 0, 0},       [317 - 201] = {"acos", 0, 1, 1, 0, 0},
	[318 - 201] = {"tan", 0, 1, 1, 0, 0},       [319 - 201] = {"atan", 0, 1, 1, 0, 0},
	[320 - 201] = {"atan2", 0, 2, 1, 0, 0},     [321 - 201] = {"max", 0, 2, 0, 0, 0},
	[322 - 201] = {"max", 0, 2, 0, 0, 0},       [323 - 201] = {"max", 0, 2, 0, 0, 0},
	[324 - 201] = {"max", 0, 2, 0, 0, 0},       [325 - 201] = {"fmax", 0, 2, 1, 0, 0},
	[326 - 201] = {"min", 0, 2, 0, 0, 0},       [327 - 201] = {"min", 0, 2, 0, 0, 0},
	[328 - 201] = {"min", 0, 2, 0, 0, 0},       [329 - 201] = {"min", 0, 2, 0, 0, 0},
	[330 - 201] = {"fmin", 0, 2, 1, 0, 0},      [331 - 201] = {"round", 0, 1, 1, 0, 0},
	[332 - 201] = {"floor", 0, 1, 1, 0, 0},     [333 - 201] = {"ceil", 0, 1, 1, 0, 0},
	[334 - 201] = {"clamp", 0, 3, 0, 0, 0},     [335 - 201] = {"clamp", 0, 3, 0, 0, 0},
	[336 - 201] = {"fclamp", 0, 3, 1, 0, 0},    [337 - 201] = {"lerp", 0, 3, 1, 0, 0},
	[338 - 201] = {"sign", 0, 1, 0, 0, 0},      [339 - 201] = {"sign", 0, 1, 0, 0, 0},
	[340 - 201] = {"fsign", 0, 1, 1, 0, 0},     [341 - 201] = {"(s8)", -1, 1, 0, 0, 0},
	[342 - 201] = {"(s8)", -1, 1, 0, 0, 0},     [343 - 201] = {"(u8)", -1, 1, 0, 0, 0},
	[344 - 201] = {"(u8)", -1, 1, 0, 0, 0},     [345 - 201] = {"(s16)", -1, 1, 0, 0, 0},
	[346 - 201] = {"(s16)", -1, 1, 0, 0, 0},    [347 - 201] = {"(u16)", -1, 1, 0, 0, 0},
	[348 - 201] = {"(u16)", -1, 1, 0, 0, 0},    [350 - 201] = {"(int)", -1, 1, 1, 0, 0},
	[351 - 201] = {"(int)", -1, 1, 1, 0, 0},    [353 - 201] = {"(s64)", -1, 1, 0, 0, 0},
	[354 - 201] = {"(s64)", -1, 1, 1, 0, 0},    [355 - 201] = {"(s64)", -1, 1, 1, 0, 0},
	[356 - 201] = {"(u64)(u32)", -1, 1, 0, 0, 0}, [357 - 201] = {"(float)", -1, 1, 0, 0, 0},
	[358 - 201] = {"(float)(u32)", -1, 1, 0, 0, 0}, [359 - 201] = {"(float)(s64)", -1, 1, 0, 0, 0},
	[360 - 201] = {"(float)(u64)", -1, 1, 0, 0, 0}, [361 - 201] = {"(float)(double)", -1, 1, 0, 0, 0},
	[362 - 201] = {"(double)", -1, 1, 0, 0, 0}, [363 - 201] = {"(double)(u32)", -1, 1, 0, 0, 0},
	[364 - 201] = {"(double)(s64)", -1, 1, 0, 0, 0}, [365 - 201] = {"(double)(u64)", -1, 1, 0, 0, 0},
	[366 - 201] = {"(double)", -1, 1, 1, 0, 0},
};

static int lift_arith(Lifter *L, int op) {
	if (op < 201 || op > 366 || (op > 232 && op < 250) || (op > 249 && op < 250)) {
		return 0;
	}
	const ArithOp *a = &ARITH[op - 201];
	if (!a->text) {
		return 0;
	}
	if (a->cmp) {
		cmpop(L, a->text, a->neg, a->fl);
	} else if (a->prec == -1) {
		cast(L, a->text, a->fl);
	} else if (a->prec == 0) {
		call1(L, a->text, a->nargs, a->fl);
	} else if (a->nargs == 1) {
		unop(L, a->text, a->fl);
	} else {
		binop(L, a->text, a->prec, a->fl);
	}
	return 1;
}

// ---- vector ops (a vector is 2 slots: x, y, z, w floats)

static int lift_vector(Lifter *L, const Insn *in) {
	static const char *VEC2[] = {"vadd", "vsub", "vmul", "vdiv", "vmin", "vmax"};
	int op = in->op;
	const char *args;
	switch (op) {
	case 473: case 474: case 475: case 476: case 477: case 478:
		args = pop_list(L, 4, 1);
		push_group(L, afmt(L, "%s(%s)", VEC2[op - 473], args), P_POSTFIX, 2, 1);
		return 1;
	case 479: case 480: case 482:
		args = pop_list(L, 6, 1);
		push_group(L, afmt(L, "%s(%s)", op == 479 ? "vclamp" : op == 480 ? "vlerp" : "vfma", args), P_POSTFIX, 2,
		           1);
		return 1;
	case 481: args = pop_list(L, 3, 1); push_group(L, afmt(L, "vscale(%s)", args), P_POSTFIX, 2, 1); return 1;
	case 488: args = pop_list(L, 3, 1); push_group(L, afmt(L, "vec3(%s)", args), P_POSTFIX, 2, 1); return 1;
	case 483: case 486: call1(L, op == 483 ? "vdot4" : "vdot3", 4, 1); return 1;
	case 484: case 487:
		args = pop_list(L, 2, 1);
		push_group(L, afmt(L, "%s(%s)", op == 484 ? "vnormalize4" : "vnormalize3", args), P_POSTFIX, 2, 1);
		return 1;
	case 485: args = pop_list(L, 1, 1); push_group(L, afmt(L, "vsplat(%s)", args), P_POSTFIX, 2, 1); return 1;
	case 489: {
		Val x = mkfloat(L, rd32(in->o)), y = mkfloat(L, rd32(in->o + 4)), z = mkfloat(L, rd32(in->o + 8));
		push_group(L, afmt(L, "vec3(%s, %s, %s)", x.s, y.s, z.s), P_POSTFIX, 2, 0);
		return 1;
	}
	}
	return 0;
}

// ---- the dispatcher, split by opcode range to keep each part readable

static int lift_vars(Lifter *L, const Insn *in) {
	const uint8_t *o = in->o;
	int op = in->op;
	if (op >= 2 && op <= 6) { push_var(L, 1, op - 2); return 1; }
	if (op >= 13 && op <= 19) { push_var(L, 0, op - 13); return 1; }
	if (op >= 24 && op <= 30) { pop_var(L, 0, op - 24); return 1; }
	switch (op) {
	case 1: push_var(L, 1, o[0]); return 1;
	case 12: push_var(L, 0, o[0]); return 1;
	case 393: push_var(L, 0, rd16(o)); return 1;
	case 7: case 8: for (int k = 0; k < o[1]; k++) push_var(L, 1, o[0] + k); return 1;
	case 20: case 21: for (int k = 0; k < o[1]; k++) push_var(L, 0, o[0] + k); return 1;
	case 394: for (int k = 0; k < rd16(o + 2); k++) push_var(L, 0, rd16(o) + k); return 1;
	case 9: pop_var(L, 1, o[0]); return 1;
	case 23: pop_var(L, 0, o[0]); return 1;
	case 396: pop_var(L, 0, rd16(o)); return 1;
	case 10: pop_vars(L, 1, o[0], o[1]); return 1;
	case 31: pop_vars(L, 0, o[0], o[1]); return 1;
	case 397: pop_vars(L, 0, rd16(o), rd16(o + 2)); return 1;
	case 11: push_addr(L, var_name(L, 1, o[0])); return 1;
	case 22: push_addr(L, var_name(L, 0, o[0])); return 1;
	case 395: push_addr(L, var_name(L, 0, rd16(o))); return 1;
	case 32: {
		Val v = pop(L);
		const char *name = var_name(L, 0, o[0]);
		spill_all(L, name);
		emit(L, 0, afmt(L, "%s = %s;", name, render(L, v, 0)));
		push_var(L, 0, o[0]);
		return 1;
	}
	case 259: incdec(L, var_name(L, 1, o[0]), "++"); return 1;
	case 260: incdec(L, var_name(L, 0, o[0]), "++"); return 1;
	case 266: incdec(L, var_name(L, 1, o[0]), "--"); return 1;
	case 267: incdec(L, var_name(L, 0, o[0]), "--"); return 1;
	case 263: case 264: case 270: case 271: {
		const char *name = var_name(L, op == 263 || op == 270, o[0]);
		const char *t = new_temp(L);
		spill_all(L, name);
		emit(L, 0, afmt(L, "%s = %s%s;", t, name, op <= 264 ? "++" : "--"));
		push(L, mkval(t, P_ATOM, V_VAR));
		return 1;
	}
	case 490: case 492: {
		int arg = op == 490;
		push_group(L, afmt(L, "{%s, %s}", var_name(L, arg, o[0]), var_name(L, arg, o[0] + 1)), P_ATOM, 2, 0);
		return 1;
	}
	case 491: case 493: case 494: {
		int arg = op == 491;
		const char *v = pop_list(L, 2, 1);
		const char *name = afmt(L, "{%s, %s}", var_name(L, arg, o[0]), var_name(L, arg, o[0] + 1));
		spill_all(L, var_name(L, arg, o[0]));
		emit(L, 0, afmt(L, "%s = %s;", name, v));
		if (op == 494) {
			push_group(L, name, P_ATOM, 2, 0);
		}
		return 1;
	}
	}
	return 0;
}

static int lift_consts(Lifter *L, const Insn *in) {
	const uint8_t *o = in->o;
	int op = in->op;
	if (op >= 33 && op <= 42) { push(L, mkconst(L, (uint64_t)(op - 33), 32)); return 1; }
	switch (op) {
	case 43: push(L, mkconst(L, 0xFFFFFFFFu, 32)); return 1;
	case 44: push(L, mkfloat(L, 0x3F800000u)); return 1;
	case 45: push(L, mkconst(L, o[0], 32)); return 1;
	case 46: case 47: note_constant(L, rd32(o)); push(L, mkconst(L, rd32(o), 32)); return 1;
	case 48: push(L, mkconst(L, rd64(o), 64)); return 1;
	case 49: for (int k = 0; k < 4; k++) push(L, mkconst(L, o[k], 32)); return 1;
	case 50: for (int k = 0; k < 4; k++) push(L, mkconst(L, rd32(o + 4 * k), 32)); return 1;
	case 51: push(L, mkval(afmt(L, "BIT(%d)", o[0]), P_ATOM, 0)); return 1;
	case 52: push(L, mkval(afmt(L, "native_global_%x", rd32(o)), P_ATOM, 0)); return 1;
	case 126: push(L, mkval(afmt(L, "&%s", func_ref_name(L, o[0], rd32(o + 1))), P_UNARY, 0)); return 1;
	case 152: push(L, mkval("engine_singleton_46", P_ATOM, 0)); return 1;
	case 153: push(L, mkval(afmt(L, "typeof_%s", class_name(L, rd32(o))), P_ATOM, 0)); return 1;
	case 401: push(L, mkval(afmt(L, "&%s", engine_fn(L, o[1], o[0])), P_UNARY, 0)); return 1;
	}
	return 0;
}

static int lift_stack_ops(Lifter *L, const Insn *in) {
	const uint8_t *o = in->o;
	switch (in->op) {
	case 0: return 1;
	case 53: {
		Val v = pop(L);
		if (v.flags & V_IMPURE) {
			v = spill(L, v, 0);
		}
		push(L, v);
		push(L, v);
		return 1;
	}
	case 54: {
		Val *v = arena_alloc(&L->arena, sizeof(Val) * (size_t)(o[0] + 1));
		pop_vals(L, o[0], v);
		for (int k = 0; k < o[0]; k++) {
			v[k] = (v[k].flags & V_IMPURE) ? spill(L, v[k], 0) : v[k];
		}
		for (int r = 0; r < 2; r++) {
			for (int k = 0; k < o[0]; k++) {
				push(L, v[k]);
			}
		}
		return 1;
	}
	case 55: {
		Val *v = peek(L, (int8_t)o[0]);
		if (v->flags & V_IMPURE) {
			*v = spill(L, *v, 0);
		}
		push(L, *v);
		return 1;
	}
	case 128: {
		Val v = pop(L);
		if (v.flags & V_IMPURE) {
			spill_all(L, NULL);
			emit(L, 0, afmt(L, "%s;", render(L, v, 0)));
		}
		return 1;
	}
	case 129: for (int k = 0; k < o[0]; k++) lift_stack_ops(L, &(Insn){.op = 128}); return 1;
	case 130: {
		int n = o[0];
		if (n < 1) {
			return 1;
		}
		Val *v = arena_alloc(&L->arena, sizeof(Val) * (size_t)n);
		pop_vals(L, n, v);
		push(L, v[n - 1]);
		for (int k = 0; k < n - 1; k++) {
			push(L, v[k]);
		}
		return 1;
	}
	case 143: {
		Val *v = peek(L, o[0]);
		*v = mkval(afmt(L, "%s + 8", wrap(L, v, P_ADD)), P_ADD, v->flags & V_IMPURE);
		return 1;
	}
	case 249: {
		Val *v = peek(L, o[0]);
		*v = mkval(afmt(L, "*%s", wrap(L, v, P_UNARY)), P_UNARY, V_IMPURE);
		return 1;
	}
	case 368: lift_new_tmp(L, o[0], o[1] ? o[1] - 1 : 0); return 1;
	case 402: lift_new_tmp(L, rd16(o), o[2] ? o[2] - 1 : 0); return 1;
	case 472: {
		int n = o[0], t = new_tmp_struct(L, n);
		Val *v = arena_alloc(&L->arena, sizeof(Val) * (size_t)(n + 1));
		pop_vals(L, n, v);
		for (int k = 0; k < n && k < TMP_MAX_SLOTS; k++) {
			L->tmps[t].slot[k] = (v[k].flags & V_IMPURE) ? spill(L, v[k], 0) : v[k];
		}
		materialize(L, t);
		for (int k = 0; k < n; k++) {
			Val s = mkval(NULL, P_ATOM, V_TMPSLOT);
			s.tmp = t;
			s.tslot = k;
			push(L, s);
		}
		push(L, mkval(afmt(L, "&%s", L->tmps[t].name), P_UNARY, 0));
		return 1;
	}
	}
	return 0;
}

static int lift_memory(Lifter *L, const Insn *in, const Effect *e) {
	const uint8_t *o = in->o;
	int op = in->op;
	if (op >= 56 && op <= 60) { load(L, o[0] + 8, TYPE_NAMES[op - 56]); return 1; }
	if (op >= 66 && op <= 71) { load(L, o[0] + 24, TYPE_NAMES[op - 66]); return 1; }
	if (op >= 80 && op <= 84) { load(L, o[0], TYPE_NAMES[op - 80]); return 1; }
	if (op >= 237 && op <= 242) { load(L, 0, TYPE_NAMES[op - 237]); return 1; }
	if (op >= 403 && op <= 408) { load(L, rd16(o) + 8, TYPE_NAMES[op - 403]); return 1; }
	if (op >= 418 && op <= 423) { load(L, rd16(o), TYPE_NAMES[op - 418]); return 1; }
	if (op >= 73 && op <= 78) { stack_field(L, o[0], o[1], TYPE_NAMES[op - 73], 8); return 1; }
	if (op >= 411 && op <= 416) { stack_field(L, rd16(o), rd16(o + 2), TYPE_NAMES[op - 411], 8); return 1; }
	switch (op) {
	case 61: case 63: case 85: case 87: {
		Val self = mkval("a0", P_ATOM, V_VAR);
		uint32_t off = o[0] + (op <= 63 ? 8 : 0);
		push(L, mkval(field(L, self, off, op == 61 || op == 85 ? "u32" : "u64"), P_POSTFIX, V_IMPURE));
		return 1;
	}
	case 62: load(L, o[0] + 8, "u64"); return 1;
	case 86: load(L, o[0], "u64"); return 1;
	case 381: case 460: load(L, 8, "u32"); return 1;
	case 65: case 410: case 89: case 425: case 372: {
		uint32_t off = op == 65 ? o[0] + 8u : op == 410 ? rd16(o) + 8u : op == 89 ? o[0] : op == 425 ? rd16(o) : 8;
		Val b = pop(L);
		if (b.flags & V_STATIC) {
			push_static_addr(L, b.tmp, (uint32_t)b.c + off);
			return 1;
		}
		push(L, mkval(off ? afmt(L, "%s + 0x%x", wrap(L, &b, P_ADD), off) : render(L, b, 0), P_ADD,
		              b.flags & V_IMPURE));
		return 1;
	}
	case 64: load_block(L, o[0] + 8u, o[1]); return 1;
	case 72: load_block(L, o[0] + 24u, o[1]); return 1;
	case 88: load_block(L, o[0], o[1]); return 1;
	case 409: load_block(L, rd16(o) + 8u, rd16(o + 2)); return 1;
	case 424: load_block(L, rd16(o), rd16(o + 2)); return 1;
	case 243: load_block(L, 0, rd16(o)); return 1;
	case 495: load_block(L, o[0] + 8u, 16); return 1;
	case 497: load_block(L, o[0] + 24u, 16); return 1;
	case 499: load_block(L, o[0], 16); return 1;
	case 79: stack_field(L, o[0], o[1], "blk", o[2]); return 1;
	case 417: stack_field(L, rd16(o), rd16(o + 2), "blk", rd16(o + 4)); return 1;
	case 503: stack_field(L, o[0], o[1], "blk", 16); return 1;
	case 99: case 100: case 101: case 102: store(L, o[0] + 8u, TYPE_NAMES[op - 99 + 1 + (op >= 100)]); return 1;
	case 103: store(L, o[0] + 8u, "ref"); return 1;
	case 107: case 108: case 109: case 110: store(L, o[0] + 24u, TYPE_NAMES[op - 107 + 1 + (op >= 108)]); return 1;
	case 111: store(L, o[0] + 24u, "ref"); return 1;
	case 113: case 114: case 115: case 116: store(L, o[0], TYPE_NAMES[op - 113 + 1 + (op >= 114)]); return 1;
	case 117: store(L, o[0], "ref"); return 1;
	case 434: case 435: case 436: case 437: store(L, rd16(o) + 8u, TYPE_NAMES[op - 434 + 1 + (op >= 435)]); return 1;
	case 438: store(L, rd16(o) + 8u, "ref"); return 1;
	case 440: case 441: case 442: case 443: store(L, rd16(o), TYPE_NAMES[op - 440 + 1 + (op >= 441)]); return 1;
	case 444: store(L, rd16(o), "ref"); return 1;
	case 244: case 245: case 246: case 247: case 248: {
		static const char *T[] = {"u8", "u16", "u32", "u64", "ref"};
		Val v = pop(L), p = pop(L);
		store_to(L, p, 0, T[op - 244], v);
		return 1;
	}
	case 104: store_block(L, o[0] + 8u, slots_of(o[1]), afmt(L, "blk%d", o[1])); return 1;
	case 112: store_block(L, o[0] + 24u, slots_of(o[1]), afmt(L, "blk%d", o[1])); return 1;
	case 118: store_block(L, o[0], slots_of(o[1]), afmt(L, "blk%d", o[1])); return 1;
	case 439: store_block(L, rd16(o) + 8u, slots_of(rd16(o + 2)), afmt(L, "blk%d", rd16(o + 2))); return 1;
	case 445: store_block(L, rd16(o), slots_of(rd16(o + 2)), afmt(L, "blk%d", rd16(o + 2))); return 1;
	case 105: store_block(L, o[0] + 8u, o[1], afmt(L, "f32x%d", o[1])); return 1;
	case 119: store_block(L, o[0], o[1], afmt(L, "f32x%d", o[1])); return 1;
	case 106: store_block(L, o[0] + 8u, o[1], afmt(L, "slots%d", o[1])); return 1;
	case 120: store_block(L, o[0], o[1], afmt(L, "slots%d", o[1])); return 1;
	case 496: store_block(L, o[0] + 8u, 2, "vec"); return 1;
	case 498: store_block(L, o[0] + 24u, 2, "vec"); return 1;
	case 500: store_block(L, o[0], 2, "vec"); return 1;
	case 261: case 262: case 268: case 269: {
		Val p = pop(L);
		uint32_t off = o[0] + (op == 261 || op == 268 ? 8u : 0u);
		incdec(L, field(L, p, off, "u32"), op <= 262 ? "++" : "--");
		return 1;
	}
	case 377: {
		Val p = pop(L);
		spill_all(L, NULL);
		emit(L, 0, afmt(L, "memset(%s, 0, %u);", render(L, p, 0), rd16(o)));
		return 1;
	}
	case 378: call1(L, afmt(L, "memeq%u", rd16(o)), 2, 0); return 1;
	case 470: call1(L, afmt(L, "alloca_align%u", 1u << (o[0] & 31)), 1, 0); return 1;
	}
	(void)e;
	return 0;
}

static int lift_statics(Lifter *L, const Insn *in) {
	const uint8_t *o = in->o;
	int op = in->op;
	if (op >= 90 && op <= 95) { push_static(L, o, TYPE_NAMES[op - 90]); return 1; }
	if (op >= 426 && op <= 431) {
		push(L, mkval(static_name(L, o[0], rd32(o + 1), TYPE_NAMES[op - 426]), P_ATOM, V_IMPURE));
		return 1;
	}
	if (op >= 451 && op <= 456) {
		push(L, mkval(table_name(L, o[0], rd32(o + 1), TYPE_NAMES[op - 451]), P_ATOM, V_IMPURE));
		return 1;
	}
	switch (op) {
	case 96: push_group(L, static_name(L, o[0], o[1], afmt(L, "blk%d", o[2])), P_ATOM, slots_of(o[2]), 1); return 1;
	case 432:
		push_group(L, static_name(L, o[0], rd32(o + 1), afmt(L, "blk%d", rd16(o + 5))), P_ATOM, slots_of(rd16(o + 5)),
		           1);
		return 1;
	case 457:
		push_group(L, table_name(L, o[0], rd32(o + 1), afmt(L, "blk%d", rd16(o + 5))), P_ATOM, slots_of(rd16(o + 5)),
		           1);
		return 1;
	case 97: push_static_addr(L, o[0], o[1]); return 1;
	case 433: push_static_addr(L, o[0], rd32(o + 1)); return 1;
	case 458: push(L, mkval(afmt(L, "&%s", table_name(L, o[0], rd32(o + 1), "u64")), P_UNARY, 0)); return 1;
	case 501: push_group(L, static_name(L, o[0], rd32(o + 1), "vec"), P_ATOM, 2, 1); return 1;
	case 504: push_group(L, table_name(L, o[0], rd32(o + 1), "vec"), P_ATOM, 2, 1); return 1;
	case 121: store_static(L, o[0], o[1], "u8"); return 1;
	case 122: store_static(L, o[0], o[1], "u16"); return 1;
	case 123: store_static(L, o[0], o[1], "u32"); return 1;
	case 124: store_static(L, o[0], o[1], "u64"); return 1;
	case 125: store_static_block(L, o[0], o[1], o[2]); return 1;
	case 446: store_static(L, o[0], rd32(o + 1), "u8"); return 1;
	case 447: store_static(L, o[0], rd32(o + 1), "u16"); return 1;
	case 448: store_static(L, o[0], rd32(o + 1), "u32"); return 1;
	case 449: store_static(L, o[0], rd32(o + 1), "u64"); return 1;
	case 450: store_static_block(L, o[0], rd32(o + 1), rd16(o + 5)); return 1;
	case 502: store_static_block(L, o[0], rd32(o + 1), 16); return 1;
	case 459: {
		int bytes = rd16(o + 5);
		const char *list = pop_list(L, bytes ? slots_of(bytes) : 1, 0);
		spill_all(L, NULL);
		emit(L, 0, afmt(L, "%s = {%s};", table_name(L, o[0], rd32(o + 1), afmt(L, "blk%d", bytes)), list));
		return 1;
	}
	}
	return 0;
}

static int lift_objects(Lifter *L, const Insn *in, const Effect *e) {
	const uint8_t *o = in->o;
	switch (in->op) {
	case 127: case 400: {
		Val obj = pop(L);
		uint32_t id = rd32(o);
		int slot = in->op == 127 ? o[4] : rd16(o + 4);
		push(L, mkval(afmt(L, "&%s->%s_m%d", wrap(L, &obj, P_POSTFIX), class_name(L, id), slot), P_UNARY,
		              obj.flags & V_IMPURE));
		return 1;
	}
	case 141: call1(L, afmt(L, "as_%s", class_name(L, rd32(o))), 1, 0); return 1;
	case 142: call1(L, afmt(L, "as_E%u", o[0]), 1, 0); return 1;
	case 147: call1(L, afmt(L, "box_E%u", o[0]), 1, 0); return 1;
	case 379: call1(L, afmt(L, "box_%s", class_name(L, rd32(o))), 1, 0); return 1;
	case 149: call1(L, afmt(L, "box_E%u", o[0]), e->pops, 0); return 1;
	case 150: call1(L, afmt(L, "new_%s", class_name(L, rd32(o))), e->pops, 0); return 1;
	case 151: lift_new_object(L, in); return 1;
	case 98: push_group(L, afmt(L, "builtin_data_%u", o[0]), P_ATOM, e->pushes, 0); return 1;
	case 370: {
		Val v = pop(L);
		push_group(L, afmt(L, "unbox_E%u(%s)", o[0], render(L, v, 0)), P_POSTFIX, e->pushes, 1);
		return 1;
	}
	case 371: {
		Val v = pop(L);
		push_group(L, afmt(L, "unbox_%s(%s)", class_name(L, rd32(o)), render(L, v, 0)), P_POSTFIX, e->pushes, 1);
		return 1;
	}
	case 373: case 374: {
		int depth = in->op == 373 ? o[1] : o[4];
		Val *v = peek(L, depth);
		const char *t = in->op == 373 ? afmt(L, "E%u", o[0]) : class_name(L, rd32(o));
		*v = mkval(afmt(L, "box_copy_%s(%s)", t, render(L, *v, 0)), P_POSTFIX, V_IMPURE);
		return 1;
	}
	case 375: case 376: {
		int n = e->pops - 1;
		const char *list = pop_list(L, n, 0);
		Val obj = pop(L);
		spill_all(L, NULL);
		const char *t = in->op == 376 ? afmt(L, "E%u", o[0]) : class_name(L, rd32(o));
		emit(L, 0, afmt(L, "*(%s*)%s = {%s};", t, wrap(L, &obj, P_UNARY), list));
		return 1;
	}
	case 380: {
		const char *args = pop_list(L, 2, 0);
		spill_all(L, NULL);
		emit(L, 0, afmt(L, "call_external(%s);", args));
		return 1;
	}
	case 140: {
		int nargs = rd16(o), nret = rd16(o + 2);
		const char *args = nargs > 1 ? pop_list(L, nargs - 1, 0) : "";
		Val fn = nargs > 0 ? pop(L) : mkval("__no_delegate", P_ATOM, 0);
		finish_call(L, afmt(L, "(*%s)(%s)", wrap(L, &fn, P_UNARY), args), nret);
		return 1;
	}
	}
	return 0;
}

static int lift_arrays(Lifter *L, const Insn *in, const Effect *e) {
	int op = in->op;
	if (op == 154 || (op >= 382 && op <= 386) || op == 155 || op == 387) {
		Val i = pop(L), a = pop(L);
		const char *t = afmt(L, "%s%s[%s]", op == 155 ? "&" : "", wrap(L, &a, P_POSTFIX), render(L, i, 0));
		if (op == 387) {
			push_group(L, t, P_POSTFIX, e->pushes, 1);
		} else {
			push(L, mkval(t, op == 155 ? P_UNARY : P_POSTFIX, V_IMPURE));
		}
		return 1;
	}
	if (op == 148 || (op >= 388 && op <= 391) || op == 392) {
		int n = op == 392 ? in->o[0] : 1;
		const char *v = pop_list(L, n, 0);
		Val i = pop(L), a = pop(L);
		spill_all(L, NULL);
		emit(L, 0, afmt(L, "%s[%s] = %s%s%s;", wrap(L, &a, P_POSTFIX), render(L, i, 0), n > 1 ? "{" : "", v,
		                n > 1 ? "}" : ""));
		return 1;
	}
	if (op == 471) {
		Val i = pop(L), a = pop(L);
		push(L, mkval(afmt(L, "&(*%s)[%s * %u]", wrap(L, &a, P_UNARY), render(L, i, 0), in->o[0]), P_UNARY,
		              impure2(&a, &i)));
		return 1;
	}
	return 0;
}

static int lift_misc(Lifter *L, const Insn *in) {
	const uint8_t *o = in->o;
	switch (in->op) {
	case 197: case 198: logical_not(L, 0); return 1;
	case 199: case 200: logical_not(L, 1); return 1;
	case 233: {
		Val b = pop(L), a = pop(L), c = pop(L);
		push(L, mkval(afmt(L, "%s ? %s : %s", wrap(L, &c, P_COND + 1), wrap(L, &b, P_COND + 1),
		                   wrap(L, &a, P_COND)), P_COND, (a.flags | b.flags | c.flags) & V_IMPURE));
		return 1;
	}
	case 234: case 235: case 236: {
		Val c = pop(L);
		uint64_t v0 = in->op == 234 ? o[0] : in->op == 235 ? rd32(o) : rd64(o);
		uint64_t v1 = in->op == 234 ? o[1] : in->op == 235 ? rd32(o + 4) : rd64(o + 8);
		int bits = in->op == 236 ? 64 : 32;
		Val x = mkconst(L, v1, bits), y = mkconst(L, v0, bits);
		push(L, mkval(afmt(L, "%s ? %s : %s", wrap(L, &c, P_COND + 1), x.s, y.s), P_COND, c.flags & V_IMPURE));
		return 1;
	}
	case 258: case 265: {
		Val v = pop(L);
		push(L, mkval(afmt(L, "%s %s 1", wrap(L, &v, P_ADD), in->op == 258 ? "+" : "-"), P_ADD, v.flags & V_IMPURE));
		return 1;
	}
	}
	if (in->op >= 461 && in->op <= 469) {
		emit(L, in->pos, afmt(L, "/* field watch hook op %d (no stack effect) */", in->op));
		return 1;
	}
	if (in->op >= 507 && in->op <= 529) {
		return 1;
	}
	return 0;
}

static int lift_returns(Lifter *L, const Insn *in) {
	switch (in->op) {
	case OP_RETURN: emit(L, 0, "return;"); return 1;
	case OP_RETURN_VALUE: {
		Val v = pop(L);
		emit(L, 0, afmt(L, "return %s;", render(L, v, 0)));
		return 1;
	}
	case OP_RETURN_MULTI: emit(L, 0, afmt(L, "return {%s};", pop_list(L, in->o[0], 0))); return 1;
	case OP_ENTER: case OP_ENTER_WIDE: case OP_ENTER_ALIGNED: return 1;
	}
	return 0;
}

static int lift_control(Lifter *L, const Insn *in) {
	if (in->op == OP_JMP32 || in->op == OP_JMP8) {
		L->bo[L->cur].term_addr = in->pos;
		return 1;
	}
	if (insn_is_cond_jump(in->op)) {
		lift_cond_jump(L, in);
		return 1;
	}
	if (in->op == OP_SWITCH) {
		Val v = pop(L);
		L->bo[L->cur].switch_expr = render(L, v, 0);
		L->bo[L->cur].term_addr = in->pos;
		return 1;
	}
	return 0;
}

static int lift_calls(Lifter *L, const Insn *in, const Effect *e) {
	switch (in->op) {
	case OP_CALL_PTR32: case OP_CALL_PTR16: lift_direct_call(L, in, e); return 1;
	case OP_NATIVE: lift_native(L, in); return 1;
	case 135: case 136: case 137: case 399: lift_vcall(L, in, e); return 1;
	case 138: lift_engine_call(L, in, e); return 1;
	case 367: case 369: lift_engine_ctor(L, in, e); return 1;
	}
	return 0;
}

// Generic lifting for an opcode without a specific rule: keeps the stack exact.
static void lift_generic(Lifter *L, const Insn *in, const Effect *e) {
	const char *args = pop_list(L, e->pops, 0);
	const char *text = afmt(L, "__op%d_%s(%s)", in->op, mnemonic_of(in->op), args);
	finish_call(L, text, e->pushes);
}

// Lifts one instruction with a known effect; returns 0 if it fell back to the generic form.
int lift_insn(Lifter *L, const Insn *in, const Effect *e) {
	if (lift_vars(L, in) || lift_consts(L, in) || lift_stack_ops(L, in) || lift_memory(L, in, e) ||
	    lift_statics(L, in) || lift_objects(L, in, e) || lift_arrays(L, in, e) || lift_calls(L, in, e) ||
	    lift_control(L, in) || lift_returns(L, in) || lift_vector(L, in) || lift_arith(L, in->op) ||
	    lift_misc(L, in)) {
		return 1;
	}
	lift_generic(L, in, e);
	return 0;
}

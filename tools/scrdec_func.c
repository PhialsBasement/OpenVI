// scrdec: decompiles functions and programs: lifts every block (stack values that cross a
// merge point become phi variables), structures, and prints with a program header.
#include <stdlib.h>
#include <string.h>

#include "scrdec_lift.h"

long struct_print(Lifter *L, FILE *out);

static const char *phi_name(Lifter *L, int block, int slot) { return afmt(L, "ph%d_%d", block, slot); }

static int merges(const Func *f, int succ, int from) {
	const Block *s = &f->blocks[succ];
	return s->height_in > 0 && !(s->npred == 1 && s->pred[0] == from && succ != from);
}

static void declare_name(Lifter *L, const char *n) {
	size_t len = strlen(n) + 2;
	if (L->decl_len + len + 1 > L->decl_cap) {
		L->decl_cap = (L->decl_len + len + 1) * 2;
		L->decl = realloc(L->decl, L->decl_cap);
	}
	L->decl_len += (size_t)sprintf(L->decl + L->decl_len, "%s%s", L->decl_len ? ", " : "", n);
}

// A value can stand for a merged slot when every predecessor leaves the same pure text there.
static int shared_slot(Lifter *L, int s, int slot, Val *out) {
	const Block *bl = &L->f->blocks[s];
	const char *text = NULL;
	for (int j = 0; j < bl->npred; j++) {
		const BlockOut *p = &L->bo[bl->pred[j]];
		if (!p->exit_stack || !p->lifted || p->exit_h != bl->height_in) {
			return 0;
		}
		Val v = p->exit_stack[slot];
		if (v.flags & (V_IMPURE | V_TMPSLOT | V_TMPADDR)) {
			return 0;
		}
		const char *t = render(L, v, 0);
		if (text && strcmp(text, t)) {
			return 0;
		}
		text = t;
		*out = v;
	}
	return text != NULL;
}

// True if text names one of the phi variables of block s.
static int mentions_phis(Lifter *L, int s, const char *text) {
	const BlockOut *o = &L->bo[s];
	if (!strstr(text, "ph")) {
		return 0;
	}
	for (int i = 0; i < L->f->blocks[s].height_in; i++) {
		if (o->phi[i] && mentions(text, phi_name(L, s, i))) {
			return 1;
		}
	}
	return 0;
}

// Appends "ph<s>_i = value" for the edge p -> s at the end of p (before its branch).
static void assign_edge(Lifter *L, int p, int s) {
	BlockOut *po = &L->bo[p], *so = &L->bo[s];
	if (!po->lifted || !po->exit_stack || po->exit_h != L->f->blocks[s].height_in) {
		return;
	}
	int saved = L->cur;
	uint32_t saved_addr = L->addr;
	L->cur = p;
	L->addr = po->term_addr ? po->term_addr : L->f->ins[L->f->blocks[p].last].pos;
	if (po->cond_taken && mentions_phis(L, s, po->cond_fall)) {
		const char *t = new_temp(L);
		emit(L, 0, afmt(L, "%s = %s;", t, po->cond_fall));
		po->cond_fall = t;
		po->cond_taken = afmt(L, "!%s", t);
	}
	if (po->switch_expr && mentions_phis(L, s, po->switch_expr)) {
		const char *t = new_temp(L);
		emit(L, 0, afmt(L, "%s = %s;", t, po->switch_expr));
		po->switch_expr = t;
	}
	int h = po->exit_h;
	const char **vals = arena_alloc(&L->arena, sizeof(char *) * (size_t)(h + 1));
	for (int i = 0; i < h; i++) {
		vals[i] = so->phi[i] ? render_list(L, &po->exit_stack[i], 1, 0) : NULL;
		if (vals[i] && mentions_phis(L, s, vals[i]) && strcmp(vals[i], phi_name(L, s, i))) {
			const char *t = new_temp(L);
			emit(L, 0, afmt(L, "%s = %s;", t, vals[i]));
			vals[i] = t;
		}
	}
	for (int i = 0; i < h; i++) {
		if (vals[i] && strcmp(vals[i], phi_name(L, s, i))) {
			emit(L, 0, afmt(L, "%s = %s;", phi_name(L, s, i), vals[i]));
		}
	}
	L->cur = saved;
	L->addr = saved_addr;
}

// Chooses the entry stack of block b: the predecessor's stack, shared values, or phi variables.
static void entry_stack(Lifter *L, int b) {
	const Block *bl = &L->f->blocks[b];
	BlockOut *o = &L->bo[b];
	L->sp = 0;
	o->entry_decided = 1;
	if (bl->height_in <= 0) {
		return;
	}
	o->phi = arena_alloc(&L->arena, (size_t)bl->height_in);
	if (!merges(L->f, b, bl->pred[0]) && L->bo[bl->pred[0]].exit_stack &&
	    L->bo[bl->pred[0]].exit_h == bl->height_in) {
		memset(o->phi, 0, (size_t)bl->height_in);
		for (int k = 0; k < bl->height_in; k++) {
			push(L, L->bo[bl->pred[0]].exit_stack[k]);
		}
		return;
	}
	for (int k = 0; k < bl->height_in; k++) {
		Val v;
		o->phi[k] = !shared_slot(L, b, k, &v);
		if (o->phi[k]) {
			declare_name(L, phi_name(L, b, k));
			v = mkval(phi_name(L, b, k), P_ATOM, V_VAR);
		}
		push(L, v);
	}
	for (int j = 0; j < bl->npred; j++) {
		assign_edge(L, bl->pred[j], b);
	}
}

// After lifting b: assignments for edges into already-decided merge blocks (loop back edges).
static void assign_phis(Lifter *L, int b) {
	const Block *bl = &L->f->blocks[b];
	for (int k = 0; k < bl->nsucc; k++) {
		int s = bl->succ[k], dup = 0;
		for (int j = 0; j < k; j++) {
			dup |= bl->succ[j] == s;
		}
		if (!dup && L->bo[s].entry_decided && L->bo[s].phi && merges(L->f, s, b)) {
			assign_edge(L, b, s);
		}
	}
}

static void save_exit(Lifter *L, int b) {
	BlockOut *o = &L->bo[b];
	o->exit_h = L->sp;
	o->exit_stack = arena_alloc(&L->arena, sizeof(Val) * (size_t)(L->sp + 1));
	for (int i = 0; i < L->sp; i++) {
		Val v = resolve_val(L, L->stk[i]);
		if (v.flags & V_TMPADDR) {
			v = mkval(render(L, v, 0), P_UNARY, 0);
		}
		o->exit_stack[i] = v;
	}
}

static void lift_block_raw(Lifter *L, int b) {
	const Block *bl = &L->f->blocks[b];
	BlockOut *o = &L->bo[b];
	o->nstmts = 0;
	o->lifted = 0;
	for (int i = bl->first; i <= bl->last; i++) {
		L->addr = L->f->ins[i].pos;
		lift_raw(L, &L->f->ins[i]);
	}
	L->st->insns_raw += bl->last - bl->first + 1;
}

static void lift_block(Lifter *L, int b) {
	const Block *bl = &L->f->blocks[b];
	BlockOut *o = &L->bo[b];
	L->cur = b;
	if (bl->height_in < 0) {
		lift_block_raw(L, b);
		return;
	}
	for (int i = bl->first; i <= bl->last; i++) {
		if (L->f->eff[i].kind != EFF_KNOWN) {
			lift_block_raw(L, b);
			return;
		}
	}
	entry_stack(L, b);
	o->lifted = 1;
	for (int i = bl->first; i <= bl->last; i++) {
		L->addr = L->f->ins[i].pos;
		lift_insn(L, &L->f->ins[i], &L->f->eff[i]);
	}
	L->st->insns_lifted += bl->last - bl->first + 1;
	if (bl->term == T_COND || bl->term == T_SWITCH) {
		spill_all(L, NULL); // values computed before the branch condition stay before it
	}
	save_exit(L, b);
	if (bl->term != T_RET) {
		assign_phis(L, b);
	}
}

static void rpo_order(const Func *f, int *order, int *n) {
	char *seen = calloc((size_t)f->nblocks, 1);
	int *stack = malloc(sizeof(int) * (size_t)f->nblocks * 2 + 2);
	int *post = malloc(sizeof(int) * (size_t)f->nblocks);
	int sp = 0, np = 0;
	stack[sp++] = 0;
	stack[sp++] = 0;
	seen[0] = 1;
	while (sp > 0) {
		int k = stack[--sp], v = stack[--sp];
		if (k < f->blocks[v].nsucc) {
			stack[sp++] = v;
			stack[sp++] = k + 1;
			int s = f->blocks[v].succ[k];
			if (!seen[s]) {
				seen[s] = 1;
				stack[sp++] = s;
				stack[sp++] = 0;
			}
			continue;
		}
		post[np++] = v;
	}
	*n = 0;
	for (int i = np - 1; i >= 0; i--) {
		order[(*n)++] = post[i];
	}
	for (int b = 0; b < f->nblocks; b++) {
		if (!seen[b]) {
			order[(*n)++] = b;
		}
	}
	free(seen);
	free(stack);
	free(post);
}

static const char *ret_type(Lifter *L, int nret) {
	return nret == 0 ? "void" : nret == 1 ? "var" : afmt(L, "var[%d]", nret);
}

static void print_function(Lifter *L, FILE *out) {
	Func *f = L->f;
	uint32_t addr = f->ins[0].pos;
	int nargs, nret;
	func_returns(f->prog, addr, &nargs, &nret);
	fprintf(out, "\n// func_%05x  @0x%05x..0x%05x  args %d  locals %d  returns %d%s\n", addr, addr,
	        f->ins[f->nins - 1].pos, f->nargs, f->nlocals, nret, is_enter(f->ins[0].op) ? "" : "  (no enter op)");
	fprintf(out, "%s func_%05x(", ret_type(L, nret), addr);
	for (int k = 0; k < f->nargs; k++) {
		fprintf(out, "%svar a%d", k ? ", " : "", k);
	}
	fputs(")\n{\n", out);
	int nlocals = L->max_local > f->nlocals ? L->max_local : f->nlocals;
	if (nlocals > 0) {
		fputs("    var ", out);
		for (int k = 0; k < nlocals; k++) {
			fprintf(out, "%sl%d", k ? ", " : "", k);
		}
		fputs(";\n", out);
	}
}

static void count_heights(Lifter *L) {
	Func *f = L->f;
	func_heights(f);
	L->st->merge_conflicts += f->merge_conflicts;
	L->st->exit_violations += f->exit_violations;
	L->st->underflows += f->underflows;
	L->st->funcs_unbalanced += f->merge_conflicts + f->exit_violations + f->underflows > 0;
}

static void decompile_function(int prog, const Insn *ins, int nins, FILE *out, DecStats *st, ScriptInfo *info) {
	Func f;
	func_build(prog, ins, nins, &f);
	func_effects(&f);
	func_resolve_unknowns(&f);
	Lifter L;
	memset(&L, 0, sizeof(L));
	L.f = &f;
	L.st = st;
	L.info = info;
	L.bo = calloc((size_t)f.nblocks, sizeof(BlockOut));
	count_heights(&L);
	for (int i = 0; i < f.nins; i++) {
		st->unknown_effects += f.eff[i].kind != EFF_KNOWN;
	}
	int *order = malloc(sizeof(int) * (size_t)f.nblocks);
	int n;
	rpo_order(&f, order, &n);
	for (int k = 0; k < n; k++) {
		lift_block(&L, order[k]);
	}
	tidy_hash_boxes(&L);
	tidy_locals(&L);
	print_function(&L, out);
	if (L.decl_len) {
		fprintf(out, "    var %s;\n", L.decl);
	}
	st->gotos += struct_print(&L, out);
	fputs("}\n", out);
	st->funcs++;
	st->insns_total += f.nins;
	free(order);
	for (int b = 0; b < f.nblocks; b++) {
		free(L.bo[b].stmts);
	}
	free(L.bo);
	free(L.stk);
	free(L.tmps);
	free(L.decl);
	arena_free(&L.arena);
	func_free(&f);
}

static int own_mission_class(const Program *p) {
	int lib = -1;
	for (uint32_t k = 1; k < p->npages; k++) {
		lib = p->pages[k].name_hash == 0xb63fe7d7u ? (int)k : lib; // 0x35b000 mission library
	}
	if (lib < 0) {
		return 0;
	}
	uint32_t base = p->pages[lib].first_id + 0x97;
	for (uint32_t c = 0; c < p->nclasses; c++) {
		if (rd32(p->data + p->class_table + (uint64_t)c * CLASS_RECORD_SIZE + 0x20) == base) {
			return 1;
		}
	}
	return 0;
}

static void print_header(int prog, FILE *out) {
	const Program *p = &g_progs[prog];
	fprintf(out, "// Decompiled by scrdec from story000_script/0x%x.bin\n", p->file_off);
	fprintf(out, "// script: %s (%s), name hash 0x%08x, code 0x%x bytes, %u classes\n", p->name, p->name_status,
	        p->name_hash, p->code_size, p->nclasses);
	fputs("// Linked pages (call targets <page>::func_<offset>, class id ranges):\n", out);
	for (uint32_t k = 1; k < p->npages; k++) {
		const Page *pg = &p->pages[k];
		fprintf(out, "//   page %u = %s (0x%x), ids 0x%04x..0x%04x, name hash 0x%08x\n", k, prog_ident(pg->prog),
		        pg->prog >= 0 ? g_progs[pg->prog].file_off : 0, pg->first_id, pg->end_id, pg->name_hash);
	}
	fprintf(out, "//   own classes: ids 0x0000..0x%04x\n", p->nclasses);
	fputs("// Conventions: see the scrdec sources\n", out);
}

int decompile_program(int prog, FILE *out, DecStats *st, ScriptInfo *info) {
	Insn *ins;
	int nins = decode_all(&g_progs[prog], &ins);
	if (nins < 0) {
		fprintf(out, "// decode error\n");
		return -1;
	}
	memset(info, 0, sizeof(*info));
	info->mission_class = own_mission_class(&g_progs[prog]);
	print_header(prog, out);
	int *starts;
	int nf = func_split(prog, ins, nins, &starts);
	info->nfuncs = nf;
	for (int k = 0; k < nf; k++) {
		int end = k + 1 < nf ? starts[k + 1] : nins;
		decompile_function(prog, ins + starts[k], end - starts[k], out, st, info);
	}
	free(starts);
	free(ins);
	return 0;
}

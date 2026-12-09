// scrdec: resolves effects that depend on runtime engine data (builtin type sizes, unresolved
// method returns, array element sizes) from stack balance, in linear passes: stack heights are
// propagated forward from the function entry and backward from returns and known merge points;
// an unknown op whose height before and after are both known gets its slot count from the
// difference. Fixed-point iteration with a hard cap; whatever stays unknown is left unresolved.
#include <stdlib.h>
#include <string.h>

#include "scrdec.h"

#define MAX_VALUE 9
#define MAX_ITERATIONS 8
#define INFER_PASSES 4
#define KEY_KIND_UNBOX 4        // KEY_UNBOX_KIND in scrdec_effect.c: only 0 or 1 extra slot
#define KEY_KIND_BUILTIN_DATA 1 // KEY_BUILTIN_DATA in scrdec_effect.c

static int is_unknown(const Effect *e) { return e->kind == EFF_KEYED || e->kind == EFF_SITE; }

static int max_value(uint64_t key) { return (int)(key >> 56) == KEY_KIND_UNBOX ? 1 : MAX_VALUE; }

// Height required before a return op, -1 for other ops.
static int return_height(const Insn *in) {
	switch (in->op) {
	case OP_RETURN: return 0;
	case OP_RETURN_VALUE: return 1;
	case OP_RETURN_MULTI: return in->o[0];
	}
	return -1;
}

// Sets every site with this key to the value (one key = one slot count within a function).
static void fix_key(Func *f, uint64_t key, int value) {
	for (int i = 0; i < f->nins; i++) {
		Effect *e = &f->eff[i];
		if (!is_unknown(e) || e->key != key) {
			continue;
		}
		e->kind = EFF_KNOWN;
		if (e->key_pops) {
			e->pops += value;
		} else {
			e->pushes += value;
		}
	}
}

// Solves an unknown op from the heights around it; returns 1 if resolved.
static int solve_op(Func *f, int i, int before, int after) {
	const Effect *e = &f->eff[i];
	int x = e->key_pops ? before + e->pushes - e->pops - after : after - before + e->pops - e->pushes;
	if (x < 0 || x > max_value(e->key)) {
		return 0;
	}
	fix_key(f, e->key, x);
	return 1;
}

// Votes for the values a function's unknowns received (called once the function is accepted).
static void commit_votes(const Func *f, const Effect *before) {
	for (int i = 0; i < f->nins; i++) {
		const Effect *b = &before[i], *e = &f->eff[i];
		if (!is_unknown(b) || e->kind != EFF_KNOWN) {
			continue;
		}
		effect_vote(b->key, b->key_pops ? e->pops - b->pops : e->pushes - b->pushes);
	}
}

typedef struct {
	int *before, *after; // stack height around each instruction, -1 if unknown
	int *entry;          // per block
	int changed;
} Heights;

static void set_entry(Heights *h, int b, int value) {
	if (value >= 0 && h->entry[b] < 0) {
		h->entry[b] = value;
		h->changed = 1;
	}
}

// Forward through block b from its entry; returns the exit height or -1.
static int forward(Func *f, Heights *h, int b) {
	const Block *bl = &f->blocks[b];
	int cur = h->entry[b];
	for (int i = bl->first; i <= bl->last; i++) {
		if (cur >= 0 && h->before[i] < 0) {
			h->before[i] = cur;
		}
		const Effect *e = &f->eff[i];
		if (e->kind == EFF_KNOWN && cur >= 0) {
			cur = cur - e->pops + e->pushes;
		} else if (is_unknown(e) && cur >= 0 && h->after[i] >= 0 && solve_op(f, i, cur, h->after[i])) {
			h->changed = 1;
			cur = h->after[i];
		} else {
			cur = h->after[i];
		}
		if (cur >= 0 && h->after[i] < 0) {
			h->after[i] = cur;
		}
	}
	return cur;
}

// Exit height of block b from any successor with a known entry, or from a return op.
static int exit_anchor(const Func *f, const Heights *h, int b) {
	const Block *bl = &f->blocks[b];
	if (bl->term == T_RET) {
		return -1;
	}
	for (int k = 0; k < bl->nsucc; k++) {
		if (h->entry[bl->succ[k]] >= 0) {
			return h->entry[bl->succ[k]];
		}
	}
	return -1;
}

// Backward through block b from its exit (or the return requirement).
static void backward(Func *f, Heights *h, int b) {
	const Block *bl = &f->blocks[b];
	int cur = exit_anchor(f, h, b);
	if (bl->term == T_RET) {
		int need = return_height(&f->ins[bl->last]);
		h->before[bl->last] = h->before[bl->last] < 0 ? need : h->before[bl->last];
		cur = need; // returns pop nothing through the effect table
	}
	for (int i = bl->last; i >= bl->first && cur >= 0; i--) {
		if (h->after[i] < 0) {
			h->after[i] = cur;
		}
		const Effect *e = &f->eff[i];
		if (is_unknown(e) && h->before[i] >= 0 && solve_op(f, i, h->before[i], cur)) {
			h->changed = 1;
		}
		if (e->kind != EFF_KNOWN) {
			return;
		}
		cur = cur - e->pushes + e->pops;
		if (h->before[i] < 0) {
			h->before[i] = cur;
		}
	}
	if (cur >= 0) {
		set_entry(h, b, cur);
	}
}

// A block with known entry and exit whose unknown ops all share one key: the key's value is
// (exit - entry - known delta) / number of sites.
static void solve_block(Func *f, Heights *h, int b) {
	const Block *bl = &f->blocks[b];
	int exit = bl->term == T_RET ? return_height(&f->ins[bl->last]) : exit_anchor(f, h, b);
	if (h->entry[b] < 0 || exit < 0) {
		return;
	}
	int delta = 0, sites = 0, sign = 0;
	uint64_t key = 0;
	for (int i = bl->first; i <= bl->last; i++) {
		const Effect *e = &f->eff[i];
		delta += e->pushes - e->pops;
		if (!is_unknown(e)) {
			continue;
		}
		if (sites && e->key != key) {
			return;
		}
		key = e->key;
		sign = e->key_pops ? -1 : 1;
		sites++;
	}
	int rest = exit - h->entry[b] - delta;
	if (!sites || rest % sites || sign * rest / sites < 0 || sign * rest / sites > max_value(key)) {
		return;
	}
	fix_key(f, key, sign * rest / sites);
	h->changed = 1;
}

static void propagate(Func *f, Heights *h) {
	for (int b = 0; b < f->nblocks; b++) {
		int out = h->entry[b] >= 0 ? forward(f, h, b) : -1;
		for (int k = 0; out >= 0 && k < f->blocks[b].nsucc; k++) {
			set_entry(h, f->blocks[b].succ[k], out);
		}
		backward(f, h, b);
		solve_block(f, h, b);
	}
}

static int count_unknown(const Func *f) {
	int n = 0;
	for (int i = 0; i < f->nins; i++) {
		n += is_unknown(&f->eff[i]);
	}
	return n;
}

// Forward/backward propagation to a fixed point (capped). With zero_entries, block entries still
// unknown after the first fixed point are assumed empty (statement boundaries) and it continues.
static void run_propagation(Func *f, int zero_entries) {
	Heights h;
	h.before = malloc(sizeof(int) * (size_t)f->nins);
	h.after = malloc(sizeof(int) * (size_t)f->nins);
	h.entry = malloc(sizeof(int) * (size_t)f->nblocks);
	memset(h.before, 0xFF, sizeof(int) * (size_t)f->nins);
	memset(h.after, 0xFF, sizeof(int) * (size_t)f->nins);
	memset(h.entry, 0xFF, sizeof(int) * (size_t)f->nblocks);
	h.entry[0] = 0;
	for (int round = 0; round < 1 + zero_entries; round++) {
		for (int it = 0; it < MAX_ITERATIONS; it++) {
			h.changed = 0;
			propagate(f, &h);
			if (!h.changed) {
				break;
			}
		}
		for (int b = 0; zero_entries && b < f->nblocks; b++) {
			h.entry[b] = h.entry[b] < 0 ? 0 : h.entry[b];
		}
	}
	free(h.before);
	free(h.after);
	free(h.entry);
}

// Default for an unknown the propagation could not pin: op-387 sites take the element size from
// the multi-slot pop/return right after them (else 1 slot); builtin data blocks take 1 slot.
static int default_value(const Func *f, int i) {
	const Effect *e = &f->eff[i];
	if (e->kind == EFF_KEYED && (int)(e->key >> 56) != KEY_KIND_BUILTIN_DATA) {
		return -1;
	}
	if (e->kind == EFF_KEYED) {
		return 1;
	}
	const Insn *n = i + 1 < f->nins ? &f->ins[i + 1] : NULL;
	switch (n ? n->op : -1) {
	case 10: case 31: return n->o[1];
	case 397: return rd16(n->o + 2);
	case OP_RETURN_MULTI: return n->o[0];
	}
	return 1;
}

// Applies the defaults, propagates again, and keeps the result only if the whole function
// then balances with no unknown left (one trial, no search).
static void try_defaults(Func *f) {
	Effect *saved = malloc(sizeof(Effect) * (size_t)f->nins);
	memcpy(saved, f->eff, sizeof(Effect) * (size_t)f->nins);
	int applied = 0;
	for (int i = 0; i < f->nins; i++) {
		int v = is_unknown(&f->eff[i]) ? default_value(f, i) : -1;
		if (v < 0) {
			continue;
		}
		uint64_t key = f->eff[i].key;
		if (f->eff[i].kind == EFF_KEYED) {
			fix_key(f, key, v);
		} else {
			f->eff[i].kind = EFF_KNOWN;
			f->eff[i].pushes += v;
		}
		applied++;
	}
	if (applied) {
		run_propagation(f, 0);
	}
	if (applied && (count_unknown(f) || func_heights(f) != 0)) {
		memcpy(f->eff, saved, sizeof(Effect) * (size_t)f->nins);
	}
	free(saved);
}

// Trial: unknown block entries are empty; kept only if the function then fully balances.
static void try_zero_entries(Func *f) {
	Effect *saved = malloc(sizeof(Effect) * (size_t)f->nins);
	memcpy(saved, f->eff, sizeof(Effect) * (size_t)f->nins);
	run_propagation(f, 1);
	if (count_unknown(f) || func_heights(f) != 0) {
		memcpy(f->eff, saved, sizeof(Effect) * (size_t)f->nins);
	}
	free(saved);
}

// Resolves the function's unknown effects in place (votes for each accepted value).
// Returns 1 if none are left, 0 if some stay unknown, -1 if there were none.
int func_resolve_unknowns(Func *f) {
	if (!count_unknown(f)) {
		return -1;
	}
	Effect *before = malloc(sizeof(Effect) * (size_t)f->nins);
	memcpy(before, f->eff, sizeof(Effect) * (size_t)f->nins);
	run_propagation(f, 0);
	if (count_unknown(f)) {
		try_zero_entries(f);
	}
	if (count_unknown(f)) {
		try_defaults(f);
	}
	if (func_heights(f) == 0) {
		commit_votes(f, before);
	}
	free(before);
	return count_unknown(f) == 0;
}

static void infer_program(int prog) {
	Insn *ins;
	int nins = decode_all(&g_progs[prog], &ins);
	if (nins < 0) {
		return;
	}
	int *starts;
	int nf = func_split(prog, ins, nins, &starts);
	for (int k = 0; k < nf; k++) {
		int end = k + 1 < nf ? starts[k + 1] : nins;
		Func f;
		func_build(prog, ins + starts[k], end - starts[k], &f);
		func_effects(&f);
		func_resolve_unknowns(&f);
		func_free(&f);
	}
	free(starts);
	free(ins);
}

// Runs the inference over all programs, or only the one at file offset `only` (if nonzero).
int infer_all(uint32_t only) {
	int total = 0;
	for (int pass = 0; pass < INFER_PASSES; pass++) {
		for (int p = 0; p < g_nprogs; p++) {
			if (!only || g_progs[p].file_off == only) {
				infer_program(p);
			}
		}
		int n = effect_resolve_votes();
		total += n;
		fprintf(stderr, "inference pass %d: %d keys resolved\n", pass + 1, n);
		if (n == 0) {
			break;
		}
	}
	return total;
}

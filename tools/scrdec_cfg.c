// scrdec: function splitting, basic blocks and stack-height checking.
#include <stdlib.h>
#include <string.h>

#include "scrdec.h"

// Instruction indices of all function starts (enter ops).
int func_split(int prog, const Insn *ins, int nins, int **starts) {
	int n = 0;
	int *v = malloc(sizeof(int) * (size_t)(nins + 1));
	for (int i = 0; i < nins; i++) {
		if (i == 0 || is_enter(ins[i].op) || is_func_start(prog, ins[i].pos)) {
			v[n++] = i;
		}
	}
	*starts = v;
	return n;
}

static int index_of_pos(const Func *f, uint32_t pos) {
	int lo = 0, hi = f->nins - 1;
	while (lo <= hi) {
		int mid = (lo + hi) / 2;
		if (f->ins[mid].pos == pos) {
			return mid;
		}
		if (f->ins[mid].pos < pos) {
			lo = mid + 1;
		} else {
			hi = mid - 1;
		}
	}
	return -1;
}

static int is_return(int op) { return op == OP_RETURN || op == OP_RETURN_VALUE || op == OP_RETURN_MULTI; }

static int ends_block(int op) { return is_return(op) || insn_is_jump(op) || op == OP_SWITCH; }

static void mark_leader(char *leader, int i, int nins) {
	if (i >= 0 && i < nins) {
		leader[i] = 1;
	}
}

static void mark_leaders(Func *f, char *leader) {
	const Program *p = &g_progs[f->prog];
	uint32_t targets[MAX_SWITCH_CASES];
	leader[0] = 1;
	for (int i = 0; i < f->nins; i++) {
		const Insn *in = &f->ins[i];
		if (!ends_block(in->op)) {
			continue;
		}
		mark_leader(leader, i + 1, f->nins);
		if (insn_is_jump(in->op)) {
			int t = index_of_pos(f, jump_target(in));
			f->bad_targets += t < 0;
			mark_leader(leader, t, f->nins);
		}
		if (in->op != OP_SWITCH) {
			continue;
		}
		int n = switch_targets(p, in, targets, MAX_SWITCH_CASES);
		f->bad_targets += n < 0;
		for (int k = 0; k < n; k++) {
			int t = index_of_pos(f, targets[k]);
			f->bad_targets += t < 0;
			mark_leader(leader, t, f->nins);
		}
	}
}

static int block_at(const Func *f, uint32_t pos) {
	int i = index_of_pos(f, pos);
	return i < 0 ? -1 : f->block_of[i];
}

static void add_succ(Block *b, int s) {
	if (s < 0) {
		return;
	}
	b->succ[b->nsucc++] = s;
}

static void set_terminator(Func *f, int bi) {
	Block *b = &f->blocks[bi];
	const Insn *last = &f->ins[b->last];
	int next = bi + 1 < f->nblocks ? bi + 1 : -1;
	uint32_t targets[MAX_SWITCH_CASES];
	int n = last->op == OP_SWITCH ? switch_targets(&g_progs[f->prog], last, targets, MAX_SWITCH_CASES) : 0;
	b->succ = malloc(sizeof(int) * (size_t)(n > 0 ? n + 2 : 2));
	b->nsucc = 0;
	if (is_return(last->op)) {
		b->term = T_RET;
	} else if (last->op == OP_JMP32 || last->op == OP_JMP8) {
		b->term = T_JMP;
		add_succ(b, block_at(f, jump_target(last)));
	} else if (insn_is_cond_jump(last->op)) {
		b->term = T_COND;
		add_succ(b, block_at(f, jump_target(last)));
		add_succ(b, next);
	} else if (last->op == OP_SWITCH) {
		b->term = T_SWITCH;
		for (int k = 0; k < n; k++) {
			add_succ(b, block_at(f, targets[k]));
		}
		add_succ(b, next);
	} else {
		b->term = next < 0 ? T_BAD : T_FALL;
		add_succ(b, next);
	}
	int want = b->term == T_COND ? 2 : b->term == T_JMP || b->term == T_FALL ? 1 : b->nsucc;
	if (b->term == T_SWITCH) {
		want = n + 1;
	}
	if (b->nsucc != want && b->term != T_RET) {
		b->term = T_BAD;
	}
}

static void link_preds(Func *f) {
	for (int i = 0; i < f->nblocks; i++) {
		for (int k = 0; k < f->blocks[i].nsucc; k++) {
			f->blocks[f->blocks[i].succ[k]].npred++;
		}
	}
	for (int i = 0; i < f->nblocks; i++) {
		f->blocks[i].pred = malloc(sizeof(int) * (size_t)(f->blocks[i].npred + 1));
		f->blocks[i].npred = 0;
	}
	for (int i = 0; i < f->nblocks; i++) {
		for (int k = 0; k < f->blocks[i].nsucc; k++) {
			Block *s = &f->blocks[f->blocks[i].succ[k]];
			int dup = s->npred > 0 && s->pred[s->npred - 1] == i;
			if (!dup) {
				s->pred[s->npred++] = i;
			}
		}
	}
}

int func_build(int prog, const Insn *ins, int nins, Func *f) {
	memset(f, 0, sizeof(*f));
	f->prog = prog;
	f->ins = ins;
	f->nins = nins;
	f->nargs = is_enter(ins[0].op) ? enter_nargs(&ins[0]) : 0;
	f->nlocals = is_enter(ins[0].op) ? enter_nlocals(&ins[0]) : 0;
	char *leader = calloc((size_t)nins + 1, 1);
	mark_leaders(f, leader);
	f->block_of = malloc(sizeof(int) * (size_t)nins);
	f->blocks = calloc((size_t)nins, sizeof(Block));
	for (int i = 0; i < nins; i++) {
		f->block_of[i] = -1;
		if (!leader[i]) {
			continue;
		}
		f->block_of[i] = f->nblocks;
		f->blocks[f->nblocks].first = i;
		f->nblocks++;
	}
	for (int b = 0; b < f->nblocks; b++) {
		f->blocks[b].last = b + 1 < f->nblocks ? f->blocks[b + 1].first - 1 : nins - 1;
	}
	for (int b = 0; b < f->nblocks; b++) {
		set_terminator(f, b);
	}
	link_preds(f);
	free(leader);
	f->eff = calloc((size_t)nins, sizeof(Effect));
	f->height = malloc(sizeof(int) * (size_t)nins);
	return 0;
}

#define ARRAY_KEY_KIND 9ull // KEY_SITE_ARRAY in scrdec_effect.c
#define MAX_BACKSCAN 64

static uint64_t fnv(uint64_t h, const void *p, size_t n) {
	const uint8_t *b = p;
	for (size_t i = 0; i < n; i++) {
		h = (h ^ b[i]) * 0x100000001B3ull;
	}
	return h;
}

// Instruction that pushed the stack slot `depth` (1 = top) before instruction i, within its
// block; returns its index and the slot's position among that instruction's pushes, or -1.
static int producer(const Func *f, int i, int depth, int *sub) {
	int need = depth;
	for (int j = i - 1; j >= 0 && i - j <= MAX_BACKSCAN; j--) {
		const Effect *e = &f->eff[j];
		if (e->kind != EFF_KNOWN || (f->block_of[j + 1] >= 0 && j + 1 != i)) {
			return -1;
		}
		if (need <= e->pushes) {
			*sub = e->pushes - need;
			return j;
		}
		need = need - e->pushes + e->pops;
	}
	return -1;
}

// Op-387 sites reading the same array (same producing instruction shape, one level of base)
// share one unknown within the function, so a block-level solve can pin them together.
static void key_array_sites(Func *f) {
	for (int i = 0; i < f->nins; i++) {
		Effect *e = &f->eff[i];
		if (e->kind != EFF_SITE) {
			continue;
		}
		int sub, j = producer(f, i, 2, &sub);
		if (j < 0) {
			continue;
		}
		uint64_t h = fnv(0xcbf29ce484222325ull, &f->ins[0].pos, 4);
		h = fnv(h, &f->ins[j].op, 2);
		h = fnv(h, f->ins[j].o, f->ins[j].len);
		h = fnv(h, &sub, sizeof(sub));
		int bsub, k = f->eff[j].pops ? producer(f, j, 1, &bsub) : -1;
		if (k >= 0) {
			h = fnv(h, &f->ins[k].op, 2);
			h = fnv(h, f->ins[k].o, f->ins[k].len);
			h = fnv(h, &bsub, sizeof(bsub));
		}
		e->key = ARRAY_KEY_KIND << 56 | (uint64_t)f->prog << 40 | (h & 0xFFFFFFFFFFull);
		int v;
		if (effect_lookup_key(e->key, &v) == 0) {
			e->kind = EFF_KNOWN;
			e->pushes += v;
		}
	}
}

void func_effects(Func *f) {
	for (int i = 0; i < f->nins; i++) {
		insn_effect(f->prog, &f->ins[i], &f->eff[i]);
	}
	key_array_sites(f);
}

static int exit_ok(const Insn *in, int h) {
	switch (in->op) {
	case OP_RETURN: return h == 0;
	case OP_RETURN_VALUE: return h == 1;
	case OP_RETURN_MULTI: return h == in->o[0];
	}
	return 1;
}

// Simulates one block from height h; returns the exit height or -1 if an effect is unknown.
static int run_block(Func *f, const Block *b, int h) {
	for (int i = b->first; i <= b->last; i++) {
		f->height[i] = h;
		const Effect *e = &f->eff[i];
		if (e->kind != EFF_KNOWN) {
			return -1;
		}
		if (!exit_ok(&f->ins[i], h)) {
			f->exit_violations++;
		}
		if (e->pops > h) {
			f->underflows++;
			h = e->pops;
		}
		h += e->pushes - e->pops;
	}
	return h;
}

// Propagates from one seed block at height 0; returns the inconsistencies found. Blocks reached
// are appended to `seen`.
static int propagate_from(Func *f, int seed, int *work, int *seen, int *nseen) {
	int before = f->merge_conflicts + f->exit_violations + f->underflows;
	int nwork = 0;
	f->blocks[seed].height_in = 0;
	work[nwork++] = seed;
	seen[(*nseen)++] = seed;
	while (nwork > 0) {
		Block *b = &f->blocks[work[--nwork]];
		int h = run_block(f, b, b->height_in);
		if (h < 0) {
			continue;
		}
		for (int k = 0; k < b->nsucc; k++) {
			Block *s = &f->blocks[b->succ[k]];
			if (s->height_in >= 0) {
				f->merge_conflicts += s->height_in != h;
				continue;
			}
			s->height_in = h;
			work[nwork++] = b->succ[k];
			seen[(*nseen)++] = b->succ[k];
		}
	}
	return f->merge_conflicts + f->exit_violations + f->underflows - before;
}

// Propagates stack heights from the entry, then through code unreachable from it (dead code,
// trailing initialisers) from height 0; an unreachable region that does not balance is left
// unlifted and not counted. Returns the number of inconsistencies.
int func_heights(Func *f) {
	f->merge_conflicts = f->exit_violations = f->underflows = 0;
	for (int i = 0; i < f->nins; i++) {
		f->height[i] = -1;
	}
	for (int b = 0; b < f->nblocks; b++) {
		f->blocks[b].height_in = -1;
	}
	int *work = malloc(sizeof(int) * (size_t)(f->nblocks + 1));
	int *seen = malloc(sizeof(int) * (size_t)(f->nblocks + 1));
	int nseen = 0;
	propagate_from(f, 0, work, seen, &nseen);
	int counted[3] = {f->merge_conflicts, f->exit_violations, f->underflows};
	for (int seed = 1; seed < f->nblocks; seed++) {
		if (f->blocks[seed].height_in >= 0) {
			continue;
		}
		nseen = 0;
		if (propagate_from(f, seed, work, seen, &nseen) == 0) {
			continue;
		}
		for (int k = 0; k < nseen; k++) {
			Block *b = &f->blocks[seen[k]];
			b->height_in = -2; // dead and inconsistent: stays raw
			for (int i = b->first; i <= b->last; i++) {
				f->height[i] = -1;
			}
		}
		f->merge_conflicts = counted[0];
		f->exit_violations = counted[1];
		f->underflows = counted[2];
	}
	for (int b = 0; b < f->nblocks; b++) {
		f->blocks[b].height_in = f->blocks[b].height_in == -2 ? -1 : f->blocks[b].height_in;
	}
	free(work);
	free(seen);
	return f->merge_conflicts + f->exit_violations + f->underflows;
}

void func_free(Func *f) {
	for (int b = 0; b < f->nblocks; b++) {
		free(f->blocks[b].succ);
		free(f->blocks[b].pred);
	}
	free(f->blocks);
	free(f->block_of);
	free(f->eff);
	free(f->height);
	memset(f, 0, sizeof(*f));
}

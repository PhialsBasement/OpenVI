// scrdec: stack effect of every opcode (from the VM handlers) and inference of the few
// effects that depend on runtime engine tables (resolved from stack balance).
#include <stdlib.h>
#include <string.h>

#include "scrdec.h"

#define KEY_MAP_BITS 21
#define KEY_MAP_SIZE (1u << KEY_MAP_BITS)
#define MAX_CANDIDATE 9

enum {
	KEY_BUILTIN_DATA = 1, // op 98: slots of a builtin data block
	KEY_BOX_TYPE,         // op 149: slots popped for a builtin type
	KEY_VALUE_CTOR,       // op 369: slots of a constructed value type
	KEY_UNBOX_KIND,       // op 370: slots pushed when unboxing a builtin type
	KEY_CLASS_SLOTS,      // ops 150/371/375: instance size of an unresolved class
	KEY_STORE_TYPE,       // op 376: slots popped for a builtin type store
	KEY_VCALL_RET,        // ops 135-137/399: return slots of an unresolved method
	KEY_ENGINE_ARGS,      // op 138: argument slots of an unknown engine method
	KEY_SITE_ARRAY,       // op 387: element slots (per site)
};

static uint64_t make_key(int kind, uint64_t a, uint64_t b) {
	return (uint64_t)kind << 56 | (a & 0xFFFFFFull) << 32 | (b & 0xFFFFFFFFull);
}

static int slots_of(int bytes) { return (bytes + 7) / 8; }

// ---- key store: votes and resolved values

typedef struct {
	uint64_t key;
	uint8_t used, resolved, value;
	uint16_t votes[MAX_CANDIDATE + 1];
} KeySlot;

static KeySlot *g_keys;

static KeySlot *key_slot(uint64_t key, int create) {
	if (!g_keys) {
		g_keys = calloc(KEY_MAP_SIZE, sizeof(KeySlot));
	}
	uint32_t h = (uint32_t)((key * 0x9E3779B97F4A7C15ull) >> (64 - KEY_MAP_BITS));
	for (uint32_t i = 0; i < KEY_MAP_SIZE; i++, h = (h + 1) & (KEY_MAP_SIZE - 1)) {
		KeySlot *s = &g_keys[h];
		if (s->used && s->key == key) {
			return s;
		}
		if (s->used) {
			continue;
		}
		if (!create) {
			return NULL;
		}
		s->used = 1;
		s->key = key;
		return s;
	}
	return NULL;
}

int effect_lookup_key(uint64_t key, int *value) {
	KeySlot *s = key_slot(key, 0);
	if (!s || !s->resolved) {
		return -1;
	}
	*value = s->value;
	return 0;
}

void effect_set_key(uint64_t key, int value) {
	KeySlot *s = key_slot(key, 1);
	if (s) {
		s->resolved = 1;
		s->value = (uint8_t)value;
	}
}

void effect_vote(uint64_t key, int value) {
	KeySlot *s = key_slot(key, 1);
	if (s && value >= 0 && value <= MAX_CANDIDATE && s->votes[value] < UINT16_MAX) {
		s->votes[value]++;
	}
}

// Resolves every voted key to its majority value; returns the number newly resolved.
int effect_resolve_votes(void) {
	int n = 0;
	for (uint32_t i = 0; g_keys && i < KEY_MAP_SIZE; i++) {
		KeySlot *s = &g_keys[i];
		if (!s->used || s->resolved) {
			continue;
		}
		int best = 0;
		for (int v = 1; v <= MAX_CANDIDATE; v++) {
			best = s->votes[v] > s->votes[best] ? v : best;
		}
		if (s->votes[best] == 0) {
			continue;
		}
		s->resolved = 1;
		s->value = (uint8_t)best;
		n++;
	}
	return n;
}

void effect_key_stats(int *resolved, int *unresolved) {
	*resolved = *unresolved = 0;
	for (uint32_t i = 0; g_keys && i < KEY_MAP_SIZE; i++) {
		if (!g_keys[i].used || (g_keys[i].key >> 56) == KEY_SITE_ARRAY) {
			continue;
		}
		if (g_keys[i].resolved) {
			(*resolved)++;
		} else {
			(*unresolved)++;
		}
	}
}

// ---- effect helpers

static void known(Effect *e, int pops, int pushes) {
	e->pops = pops;
	e->pushes = pushes;
	e->kind = EFF_KNOWN;
}

// An effect with one unknown: pushes (default) or pops; uses the resolved value if any.
static void keyed(Effect *e, int pops, int pushes, uint64_t key, int unknown_is_pops) {
	int v;
	e->pops = pops;
	e->pushes = pushes;
	e->key = key;
	e->key_pops = unknown_is_pops;
	if (effect_lookup_key(key, &v) != 0) {
		e->kind = EFF_KEYED;
		return;
	}
	e->kind = EFF_KNOWN;
	if (unknown_is_pops) {
		e->pops += v;
	} else {
		e->pushes += v;
	}
}

// Return slots of a resolved method-table target (low32 offset, bits 32-39 page, 0xFF engine).
static int target_returns(int class_prog, uint64_t t, int nargs, int *nret) {
	int page = (int)(t >> 32 & 0xFF);
	if (page == 0xFF) {
		if ((~t & 0xFF00080000ull) == 0) {
			return -1;
		}
		int argc, retc;
		uint32_t rt, nh;
		if (engine_method((int)(t >> 8 & 0xFF), (int)(t & 0xFF), &argc, &retc, &rt, &nh) != 0 ||
		    (nargs >= 0 && argc != nargs)) {
			return -1;
		}
		*nret = retc;
		return 0;
	}
	const Program *cp = &g_progs[class_prog];
	int tp = page == 0 ? class_prog : (page < (int)cp->npages ? cp->pages[page].prog : -1);
	int fargs;
	return func_returns(tp, (uint32_t)t, &fargs, nret);
}

// Return slots of an engine method called with `nargs` slots: the slot is read both as a
// vtable index (parent methods first) and as the type's own method index; a reading counts only
// if its argument count matches, and all matching readings must agree.
static int engine_vcall_returns(int type, int slot, int nargs, int *nret) {
	int owner, method, argc, retc, found = -1;
	uint32_t rt, nh;
	if (engine_vmethod(type, slot, &owner, &method) == 0 && engine_method(owner, method, &argc, &retc, &rt, &nh) == 0 &&
	    argc == nargs) {
		found = retc;
	}
	if (engine_method(type, slot, &argc, &retc, &rt, &nh) == 0 && argc == nargs) {
		if (found >= 0 && found != retc) {
			return -1;
		}
		found = retc;
	}
	if (found < 0) {
		return -1;
	}
	*nret = found;
	return 0;
}

static void vcall_effect(int prog, const Insn *in, Effect *e) {
	int nargs = in->o[0];
	uint32_t id;
	int slot;
	switch (in->op) {
	case 135: id = rd32(in->o + 1); slot = in->o[5]; break;
	case 136: id = rd16(in->o + 1); slot = in->o[3]; break;
	case 137: id = in->o[1] | 0x80000000u; slot = in->o[2]; break;
	default: id = rd32(in->o + 1); slot = rd16(in->o + 5); break;
	}
	int nret, tprog;
	uint64_t t;
	if ((id & 0x80000000u) && engine_vcall_returns((int)(id & 0x3FFF), slot, nargs, &nret) == 0) {
		known(e, nargs, nret);
		return;
	}
	if (!(id & 0x80000000u) && class_method_target(prog, id, slot, &t, &tprog) == 0 && t &&
	    target_returns(tprog, t, nargs, &nret) == 0) {
		known(e, nargs, nret);
		return;
	}
	const Program *p = &g_progs[prog];
	int page = page_of_id(p, id);
	uint32_t gid = page > 0 ? p->pages[page].name_hash : (page == 0 ? p->name_hash : 0);
	uint32_t rel = page > 0 ? id - p->pages[page].first_id : id;
	keyed(e, nargs, 0, make_key(KEY_VCALL_RET, gid, (uint64_t)rel << 16 | (uint32_t)slot), 0);
}

static void direct_call_effect(int prog, const Insn *in, Effect *e) {
	int page = in->o[0];
	uint32_t off = in->op == OP_CALL_PTR32 ? rd32(in->o + 1) : rd16(in->o + 1);
	const Program *p = &g_progs[prog];
	int tp = page == 0 ? prog : (page < (int)p->npages ? p->pages[page].prog : -1);
	int nargs, nret;
	if (func_returns(tp, off, &nargs, &nret) != 0) {
		e->kind = EFF_BAD;
		return;
	}
	known(e, nargs, nret);
}

static void engine_call_effect(const Insn *in, Effect *e) {
	int argc, retc;
	uint32_t rt, nh;
	if (engine_method(in->o[1], in->o[0], &argc, &retc, &rt, &nh) != 0) {
		e->kind = EFF_BAD;
		return;
	}
	known(e, argc, retc);
}

// Op 367: new engine object, ctor gets the object + argc-1 stack args. Op 369: value type.
static void engine_ctor_effect(const Insn *in, Effect *e) {
	int argc, retc;
	uint32_t rt, nh;
	if (engine_method(in->o[1], in->o[0], &argc, &retc, &rt, &nh) != 0 || argc < 1) {
		e->kind = EFF_BAD;
		return;
	}
	if (in->op == 367) {
		known(e, argc - 1, 1);
		return;
	}
	keyed(e, argc - 1, 0, make_key(KEY_VALUE_CTOR, rt & 0x3FFF, 0), 0);
}

static void class_slots_effect(int prog, uint32_t id, Effect *e, int pops, int pushes, int unknown_is_pops) {
	int size = class_size(prog, id);
	if (size >= 0) {
		int n = slots_of(size);
		known(e, pops + (unknown_is_pops ? n : 0), pushes + (unknown_is_pops ? 0 : n));
		return;
	}
	keyed(e, pops, pushes, make_key(KEY_CLASS_SLOTS, g_progs[prog].name_hash, id), unknown_is_pops);
}

static void memory_effect(int prog, const Insn *in, Effect *e) {
	const uint8_t *o = in->o;
	switch (in->op) {
	case 64: case 72: case 88: known(e, 1, slots_of(o[1])); return;
	case 79: known(e, o[0], slots_of(o[2])); return;
	case 104: case 112: case 118: known(e, slots_of(o[1]) + 1, 0); return;
	case 105: case 106: case 119: case 120: known(e, o[1] + 1, 0); return;
	case 125: known(e, slots_of(o[2]), 0); return;
	case 96: known(e, 0, slots_of(o[2])); return;
	case 243: known(e, 1, slots_of(rd16(o))); return;
	case 409: case 424: known(e, 1, slots_of(rd16(o + 2))); return;
	case 417: known(e, rd16(o), slots_of(rd16(o + 4))); return;
	case 432: case 457: known(e, 0, slots_of(rd16(o + 5))); return;
	case 439: case 445: known(e, slots_of(rd16(o + 2)) + 1, 0); return;
	case 450: known(e, slots_of(rd16(o + 5)), 0); return;
	case 459: {
		int n = slots_of(rd16(o + 5));
		known(e, n ? n : 1, 0);
		return;
	}
	case 150: {
		int size = class_size(prog, rd32(o));
		if (size == 0) {
			known(e, 1, 1);
			return;
		}
		class_slots_effect(prog, rd32(o), e, 0, 1, 1);
		return;
	}
	case 371: {
		int size = class_size(prog, rd32(o));
		if (size == 0) {
			known(e, 1, 1);
			return;
		}
		class_slots_effect(prog, rd32(o), e, 1, 0, 0);
		return;
	}
	case 375: class_slots_effect(prog, rd32(o), e, 1, 0, 1); return;
	default: e->kind = EFF_BAD; return;
	}
}

static int is_unary_arith(int op) {
	return (op >= 294 && op <= 295) || (op >= 302 && op <= 310) || (op >= 314 && op <= 319) ||
	       (op >= 331 && op <= 333) || (op >= 338 && op <= 366);
}

static int is_binary_arith(int op) {
	return (op >= 250 && op <= 257) || (op >= 272 && op <= 293) || (op >= 296 && op <= 301) ||
	       (op >= 311 && op <= 313) || (op >= 320 && op <= 330) || (op >= 201 && op <= 232);
}

// Small fixed effects, table-driven: op -> pops, pushes.
static int fixed_effect(int op, const uint8_t *o, Effect *e) {
	if (op >= 2 && op <= 6) { known(e, 0, 1); return 1; }
	if (op >= 13 && op <= 19) { known(e, 0, 1); return 1; }
	if (op >= 24 && op <= 30) { known(e, 1, 0); return 1; }
	if (op >= 33 && op <= 47) { known(e, 0, 1); return 1; }
	if (op >= 56 && op <= 62) { known(e, op == 61 ? 0 : 1, 1); return 1; }
	if (op >= 66 && op <= 71) { known(e, 1, 1); return 1; }
	if (op >= 73 && op <= 78) { known(e, o[0], 1); return 1; }
	if (op >= 80 && op <= 86) { known(e, op == 85 ? 0 : 1, 1); return 1; }
	if (op >= 90 && op <= 95) { known(e, 0, 1); return 1; }
	if (op >= 99 && op <= 103) { known(e, 2, 0); return 1; }
	if (op >= 107 && op <= 111) { known(e, 2, 0); return 1; }
	if (op >= 113 && op <= 117) { known(e, 2, 0); return 1; }
	if (op >= 121 && op <= 124) { known(e, 1, 0); return 1; }
	if (op >= 159 && op <= 164) { known(e, 1, 0); return 1; }
	if (op >= 165 && op <= 196) { known(e, 2, 0); return 1; }
	if (op >= 197 && op <= 200) { known(e, 1, 1); return 1; }
	if (is_binary_arith(op)) { known(e, 2, 1); return 1; }
	if (is_unary_arith(op)) { known(e, 1, 1); return 1; }
	if (op >= 237 && op <= 242) { known(e, 1, 1); return 1; }
	if (op >= 244 && op <= 248) { known(e, 2, 0); return 1; }
	if (op >= 382 && op <= 386) { known(e, 2, 1); return 1; }
	if (op >= 388 && op <= 391) { known(e, 3, 0); return 1; }
	if (op >= 403 && op <= 408) { known(e, 1, 1); return 1; }
	if (op >= 411 && op <= 416) { known(e, rd16(o), 1); return 1; }
	if (op >= 418 && op <= 423) { known(e, 1, 1); return 1; }
	if (op >= 426 && op <= 431) { known(e, 0, 1); return 1; }
	if (op >= 434 && op <= 438) { known(e, 2, 0); return 1; }
	if (op >= 440 && op <= 444) { known(e, 2, 0); return 1; }
	if (op >= 446 && op <= 449) { known(e, 1, 0); return 1; }
	if (op >= 451 && op <= 456) { known(e, 0, 1); return 1; }
	if (op >= 461 && op <= 469) { known(e, 0, 0); return 1; }
	if (op >= 473 && op <= 478) { known(e, 4, 2); return 1; }
	if (op >= 507 && op <= 529) { known(e, 0, 0); return 1; }
	return 0;
}

static int other_effect(int prog, const Insn *in, Effect *e) {
	const uint8_t *o = in->o;
	switch (in->op) {
	case 0: case 131: case 132: case 398: case 143: case 249: case 259: case 260: case 266: case 267:
	case 373: case 374: case 156: case 157: case 144: case 145: case 146:
		known(e, 0, 0); return 1;
	case 1: case 11: case 12: case 22: case 48: case 51: case 52: case 63: case 87: case 97: case 126:
	case 152: case 153: case 263: case 264: case 270: case 271: case 393: case 395: case 401: case 472:
		known(e, 0, 1); return 1;
	case 7: case 8: case 20: case 21: known(e, 0, o[1]); return 1;
	case 9: case 23: case 128: case 158: case 261: case 262: case 268: case 269: case 377: case 396:
		known(e, 1, 0); return 1;
	case 10: case 31: case 129: known(e, op_count(in), 0); return 1;
	case 32: case 53: known(e, 1, in->op == 53 ? 2 : 1); return 1;
	case 49: case 50: known(e, 0, 4); return 1;
	case 54: known(e, o[0], 2 * o[0]); return 1;
	case 55: known(e, 0, 1); return 1;
	case 65: case 89: case 127: case 400: case 141: case 142: case 147: case 234: case 235: case 236:
	case 258: case 265: case 372: case 379: case 381: case 410: case 425: case 460: case 470:
		known(e, 1, 1); return 1;
	case 130: known(e, o[0], o[0]); return 1;
	case 139: known(e, o[4], o[5]); return 1;
	case 140: known(e, rd16(o), rd16(o + 2)); return 1;
	case 148: known(e, 3, 0); return 1;
	case 151: known(e, o[4] ? o[4] - 1 : 0, (o[4] ? o[4] - 1 : 0) + 2); return 1;
	case 154: case 155: case 378: case 471: known(e, 2, 1); return 1;
	case 233: case 334: case 335: case 336: case 337: known(e, 3, 1); return 1;
	case 368: known(e, o[1] ? o[1] - 1 : 0, (o[1] ? o[1] - 1 : 0) + o[0] + 1); return 1;
	case 402: known(e, o[2] ? o[2] - 1 : 0, (o[2] ? o[2] - 1 : 0) + rd16(o) + 1); return 1;
	case 380: known(e, 2, 0); return 1;
	case 392: known(e, o[0] + 2, 0); return 1;
	case 394: known(e, 0, rd16(o + 2)); return 1;
	case 397: known(e, rd16(o + 2), 0); return 1;
	case 433: case 458: known(e, 0, 1); return 1;
	case 479: case 480: case 482: known(e, 6, 2); return 1;
	case 481: case 488: known(e, 3, 2); return 1;
	case 483: case 486: known(e, 4, 1); return 1;
	case 484: case 487: known(e, 2, 2); return 1;
	case 485: known(e, 1, 2); return 1;
	case 489: case 490: case 492: case 501: case 504: known(e, 0, 2); return 1;
	case 491: case 493: case 502: known(e, 2, 0); return 1;
	case 494: known(e, 2, 2); return 1;
	case 495: case 497: case 499: known(e, 1, 2); return 1;
	case 496: case 498: case 500: known(e, 3, 0); return 1;
	case 503: known(e, o[0], 2); return 1;
	case 506: known(e, 2, 1); return 1;
	}
	(void)prog;
	return 0;
}

void insn_effect(int prog, const Insn *in, Effect *e) {
	memset(e, 0, sizeof(*e));
	const uint8_t *o = in->o;
	if (fixed_effect(in->op, o, e) || other_effect(prog, in, e)) {
		return;
	}
	switch (in->op) {
	case 133: case 134: direct_call_effect(prog, in, e); return;
	case 135: case 136: case 137: case 399: vcall_effect(prog, in, e); return;
	case 138: engine_call_effect(in, e); return;
	case 367: case 369: engine_ctor_effect(in, e); return;
	case 98: keyed(e, 0, 0, make_key(KEY_BUILTIN_DATA, o[0], 0), 0); return;
	case 149: keyed(e, 0, 1, make_key(KEY_BOX_TYPE, o[0], 0), 1); return;
	case 370: keyed(e, 1, 1, make_key(KEY_UNBOX_KIND, o[0], 0), 0); return;
	case 376: keyed(e, 1, 0, make_key(KEY_STORE_TYPE, o[0], 0), 1); return;
	case 387:
		e->pops = 2;
		e->kind = EFF_SITE;
		e->key = make_key(KEY_SITE_ARRAY, (uint64_t)prog, in->pos);
		effect_lookup_key(e->key, &e->pushes) == 0 ? (void)(e->kind = EFF_KNOWN) : (void)0;
		return;
	}
	memory_effect(prog, in, e);
}

// Slot count operand of ops 10/31/129 (pop N into args/locals, drop N).
int op_count(const Insn *in) { return in->op == 129 ? in->o[0] : in->o[1]; }

static void interface_slot(uint32_t owner, uint32_t rel, int slot, int class_prog, uint64_t target) {
	int nret;
	if (!target || target == ~0ull || slot > 0xFFFF || target_returns(class_prog, target, -1, &nret) != 0) {
		return;
	}
	effect_vote(make_key(KEY_VCALL_RET, owner, (uint64_t)rel << 16 | (uint32_t)slot), nret);
}

// Abstract method slots get their return count from the classes that implement them.
void resolve_interface_returns(void) { for_each_interface_slot(interface_slot); }

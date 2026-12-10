// scrdec: lifter core: text arena, values, the symbolic stack, temporaries, names.
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "scrdec_lift.h"

#define ARENA_CHUNK (1u << 20)
#define CASES 530
#define SMALL_INT_LIMIT 0x10000
#define DECIMAL_LIMIT 1000000 // unnamed values below print in decimal (a hash is this small 1 time in 4,300)
#define FLOAT_EXP_MIN 0x70 // 2^-15
#define FLOAT_EXP_MAX 0x98 // 2^25

struct ArenaChunk {
	ArenaChunk *next;
	size_t used, size;
	char data[];
};

void *arena_alloc(Arena *a, size_t n) {
	n = (n + 7) & ~(size_t)7;
	if (!a->head || a->head->used + n > a->head->size) {
		size_t size = n > ARENA_CHUNK ? n : ARENA_CHUNK;
		ArenaChunk *c = malloc(sizeof(ArenaChunk) + size);
		if (!c) {
			fprintf(stderr, "out of memory\n");
			exit(1);
		}
		c->next = a->head;
		c->used = 0;
		c->size = size;
		a->head = c;
	}
	void *p = a->head->data + a->head->used;
	a->head->used += n;
	return p;
}

void arena_free(Arena *a) {
	while (a->head) {
		ArenaChunk *n = a->head->next;
		free(a->head);
		a->head = n;
	}
}

const char *afmt(Lifter *L, const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(NULL, 0, fmt, ap);
	va_end(ap);
	char *s = arena_alloc(&L->arena, (size_t)n + 1);
	va_start(ap, fmt);
	vsnprintf(s, (size_t)n + 1, fmt, ap);
	va_end(ap);
	return s;
}

const char *wrap(Lifter *L, const Val *v, int prec) {
	const char *s = render(L, *v, 0);
	return v->prec < prec ? afmt(L, "(%s)", s) : s;
}

static int ident_char(char c) { return isalnum((uint8_t)c) || c == '_'; }

// True if `name` occurs in `text` as a whole identifier.
int mentions(const char *text, const char *name) {
	size_t n = strlen(name);
	for (const char *p = strstr(text, name); p; p = strstr(p + 1, name)) {
		int before = p > text && ident_char(p[-1]);
		int after = ident_char(p[n]);
		if (!before && !after) {
			return 1;
		}
	}
	return 0;
}

Val mkval(const char *s, int prec, int flags) {
	Val v;
	memset(&v, 0, sizeof(v));
	v.s = s;
	v.prec = prec;
	v.flags = flags;
	return v;
}

Val mkconst(Lifter *L, uint64_t c, int bits) {
	Val v = mkval(NULL, P_ATOM, V_CONST);
	v.c = c;
	v.cbits = bits;
	v.s = render(L, v, 0);
	return v;
}

Val mkfloat(Lifter *L, uint32_t bits) {
	Val v = mkconst(L, bits, 32);
	v.flags |= V_FLOAT;
	v.s = render(L, v, 1);
	return v;
}

static const char *float_text(Lifter *L, uint32_t bits) {
	float f;
	memcpy(&f, &bits, 4);
	char buf[64];
	snprintf(buf, sizeof(buf), "%.9g", (double)f);
	if (!strchr(buf, '.') && !strchr(buf, 'e') && !strchr(buf, 'n') && !strchr(buf, 'i')) {
		strcat(buf, ".0");
	}
	return afmt(L, "%sf", buf);
}

static int looks_float(uint32_t c) {
	int exp = (int)(c >> 23 & 0xFF);
	return c >= SMALL_INT_LIMIT && (c & 0xFFF) == 0 && exp >= FLOAT_EXP_MIN && exp <= FLOAT_EXP_MAX;
}

const char *hash_comment(Lifter *L, uint32_t v) {
	const char *n = v >= SMALL_INT_LIMIT ? hash_label(v) : NULL;
	return n ? afmt(L, " /*%s*/", n) : "";
}

static const char *int_text(Lifter *L, uint64_t c, int bits) {
	if (bits == 64) {
		if (c >= 0xFFFFFFFFFFFF0000ull) {
			return afmt(L, "%lld", (long long)c);
		}
		return c < SMALL_INT_LIMIT ? afmt(L, "%llu", (unsigned long long)c)
		                           : afmt(L, "0x%llxll", (unsigned long long)c);
	}
	uint32_t v = (uint32_t)c;
	const char *name = hash_label(v);
	if (v >= SMALL_INT_LIMIT && name) {
		return afmt(L, "0x%08x /*%s*/", v, name);
	}
	if (v >= 0xFFFF0000u) {
		return afmt(L, "%d", (int32_t)v);
	}
	int single_bit = (v & (v - 1)) == 0;
	return v < SMALL_INT_LIMIT || (v < DECIMAL_LIMIT && !single_bit) ? afmt(L, "%u", v) : afmt(L, "0x%08x", v);
}

// Text of a value; constants are rendered as floats when used as floats (or when they look like one).
const char *render(Lifter *L, Val v, int float_hint) {
	if (v.flags & V_TMPADDR) {
		return afmt(L, "&%s", materialize(L, v.tmp));
	}
	if (v.flags & V_TMPSLOT) {
		return render(L, resolve_val(L, v), float_hint);
	}
	if (v.flags & (V_ADDR | V_STATIC)) {
		return afmt(L, "&%s", v.s);
	}
	if (!(v.flags & V_CONST)) {
		return v.s;
	}
	int as_float = v.cbits == 32 && (float_hint || (v.flags & V_FLOAT) ||
	                                 (looks_float((uint32_t)v.c) && !hash_name((uint32_t)v.c)));
	if (as_float && v.c == 0) {
		return "0.0f";
	}
	return as_float ? float_text(L, (uint32_t)v.c) : int_text(L, v.c, v.cbits);
}

// ---- symbolic stack

void push(Lifter *L, Val v) {
	if (L->sp == L->cap) {
		L->cap = L->cap ? L->cap * 2 : 64;
		L->stk = realloc(L->stk, sizeof(Val) * (size_t)L->cap);
	}
	L->stk[L->sp++] = v;
}

Val resolve_val(Lifter *L, Val v) {
	if (!(v.flags & V_TMPSLOT) || v.tmp < 0 || v.tmp >= L->ntmps) {
		return v;
	}
	TempStruct *t = &L->tmps[v.tmp];
	if (t->materialized) {
		return mkval(t->nslots == 1 ? t->name : afmt(L, "%s.s%d", t->name, v.tslot), P_POSTFIX, V_VAR);
	}
	return t->slot[v.tslot];
}

Val pop(Lifter *L) {
	if (L->sp <= 0) {
		L->st->underflows++;
		return mkval("__stack_underflow", P_ATOM, 0);
	}
	return resolve_val(L, L->stk[--L->sp]);
}

Val *peek(Lifter *L, int depth) {
	static Val missing;
	if (depth < 1 || depth > L->sp) {
		missing = mkval("__stack_underflow", P_ATOM, 0);
		return &missing;
	}
	return &L->stk[L->sp - depth];
}

void pop_vals(Lifter *L, int n, Val *out) {
	for (int i = n - 1; i >= 0; i--) {
		out[i] = pop(L);
	}
}

// Renders slots as an argument list; a whole multi-slot group prints once.
const char *render_list(Lifter *L, const Val *v, int n, int float_hint) {
	size_t cap = 64, len = 0;
	char *out = malloc(cap);
	out[0] = 0;
	for (int i = 0; i < n; i++) {
		const char *s;
		int g = v[i].group, size = v[i].gsize;
		if (g && size > 1 && v[i].gidx == 0 && i + size <= n && v[i + size - 1].group == g &&
		    v[i + size - 1].gidx == size - 1) {
			s = v[i].s;
			i += size - 1;
		} else if (g && size > 1) {
			s = afmt(L, "%s.s%d", wrap(L, &v[i], P_POSTFIX), v[i].gidx);
		} else {
			s = render(L, v[i], float_hint);
		}
		size_t need = len + strlen(s) + 3;
		if (need > cap) {
			cap = need * 2;
			out = realloc(out, cap);
		}
		len += (size_t)sprintf(out + len, "%s%s", len ? ", " : "", s);
	}
	const char *r = afmt(L, "%s", out);
	free(out);
	return r;
}

// Pops n slots and renders them as an argument list.
const char *pop_list(Lifter *L, int n, int float_hint) {
	if (n <= 0) {
		return "";
	}
	Val *v = arena_alloc(&L->arena, sizeof(Val) * (size_t)n);
	pop_vals(L, n, v);
	return render_list(L, v, n, float_hint);
}

// Pushes an n-slot value; impure or complex values go to a temporary first.
void push_group(Lifter *L, const char *text, int prec, int n, int impure) {
	if (n <= 0) {
		return;
	}
	if (n == 1) {
		push(L, mkval(text, prec, impure ? V_IMPURE : 0));
		return;
	}
	const char *name = text;
	if (impure) {
		name = new_temp(L);
		emit(L, 0, afmt(L, "%s = %s;", name, text));
	}
	int g = ++L->ngroups;
	for (int k = 0; k < n; k++) {
		Val v = mkval(name, impure ? P_ATOM : prec, V_VAR);
		v.group = g;
		v.gidx = k;
		v.gsize = n;
		push(L, v);
	}
}

static void declare(Lifter *L, const char *name) {
	size_t n = strlen(name) + 2;
	if (L->decl_len + n + 1 > L->decl_cap) {
		L->decl_cap = (L->decl_len + n + 1) * 2;
		L->decl = realloc(L->decl, L->decl_cap);
	}
	L->decl_len += (size_t)sprintf(L->decl + L->decl_len, "%s%s", L->decl_len ? ", " : "", name);
}

const char *new_temp(Lifter *L) {
	const char *name = afmt(L, "t%d", ++L->ntemps);
	declare(L, name);
	return name;
}

void emit(Lifter *L, uint32_t addr, const char *text) {
	BlockOut *b = &L->bo[L->cur];
	addr = addr ? addr : L->addr;
	if (b->nstmts == b->cap) {
		b->cap = b->cap ? b->cap * 2 : 8;
		b->stmts = realloc(b->stmts, sizeof(Stmt) * (size_t)b->cap);
	}
	b->stmts[b->nstmts].text = text;
	b->stmts[b->nstmts].addr = addr;
	b->nstmts++;
}

Val spill(Lifter *L, Val v, uint32_t addr) {
	const char *name = new_temp(L);
	emit(L, addr, afmt(L, "%s = %s;", name, render(L, v, 0)));
	Val t = mkval(name, P_ATOM, V_VAR);
	t.group = v.group;
	t.gidx = v.gidx;
	t.gsize = v.gsize;
	return t;
}

static int needs_spill(const Val *v, const char *assigned_var) {
	if (v->flags & (V_CONST | V_TMPSLOT | V_TMPADDR)) {
		return 0;
	}
	if (v->flags & V_IMPURE) {
		return 1;
	}
	return assigned_var && v->s && mentions(v->s, assigned_var);
}

// Before a statement: values still on the stack that it could change are saved in temporaries.
void spill_all(Lifter *L, const char *assigned_var) {
	for (int i = 0; i < L->sp; i++) {
		Val *v = &L->stk[i];
		if (!needs_spill(v, assigned_var)) {
			continue;
		}
		if (v->group && v->gsize > 1) {
			int g = v->group;
			const char *name = new_temp(L);
			emit(L, 0, afmt(L, "%s = %s;", name, v->s));
			for (int k = i; k < L->sp; k++) {
				if (L->stk[k].group == g) {
					L->stk[k].s = name;
					L->stk[k].flags = V_VAR;
					L->stk[k].prec = P_ATOM;
				}
			}
			continue;
		}
		*v = spill(L, *v, 0);
	}
	for (int i = 0; i < L->ntmps; i++) {
		TempStruct *t = &L->tmps[i];
		for (int k = 0; !t->materialized && k < t->nslots; k++) {
			if (needs_spill(&t->slot[k], assigned_var)) {
				t->slot[k] = spill(L, t->slot[k], 0);
			}
		}
	}
}

// ---- names

const char *static_name(Lifter *L, int page, uint32_t off, const char *type) {
	const Program *p = &g_progs[L->f->prog];
	if (page == 0) {
		return afmt(L, "s_%s_%x", type, off);
	}
	int tp = page < (int)p->npages ? p->pages[page].prog : -1;
	return afmt(L, "%s::s_%s_%x", tp >= 0 ? prog_ident(tp) : "unknown_page", type, off);
}

const char *func_ref_name(Lifter *L, int page, uint32_t off) {
	const Program *p = &g_progs[L->f->prog];
	if (page == 0) {
		return afmt(L, "func_%05x", off);
	}
	int tp = page < (int)p->npages ? p->pages[page].prog : -1;
	return afmt(L, "%s::func_%05x", tp >= 0 ? prog_ident(tp) : afmt(L, "page%d", page), off);
}

// Script-local class id as an identifier: C<id> for script classes, E<type> for engine types.
const char *class_name(Lifter *L, uint32_t id) {
	if (id & 0x80000000u) {
		return afmt(L, "E%u", id & 0x3FFF);
	}
	return afmt(L, "C%x", id);
}

// ---- raw fallback

#include "opcode_names.h"

const char *mnemonic_of(int op) {
	return op >= 0 && op < CASES && OPCODE_NAMES[op] ? OPCODE_NAMES[op] : "op";
}

void lift_raw(Lifter *L, const Insn *in) {
	char ops[3 * VM_MAX_OPERAND + 1];
	int n = 0;
	for (int i = 0; i < in->len; i++) {
		n += sprintf(ops + n, "%s%02x", i ? " " : "", in->o[i]);
	}
	ops[n] = 0;
	emit(L, in->pos, afmt(L, "__vm(%d /*%s*/, \"%s\");", in->op, mnemonic_of(in->op), ops));
}

// ---- temporary structs built on the stack (ops 368/402)

int new_tmp_struct(Lifter *L, int nslots) {
	if (L->ntmps == L->tmpcap) {
		L->tmpcap = L->tmpcap ? L->tmpcap * 2 : 16;
		L->tmps = realloc(L->tmps, sizeof(TempStruct) * (size_t)L->tmpcap);
	}
	TempStruct *t = &L->tmps[L->ntmps];
	memset(t, 0, sizeof(*t));
	t->nslots = nslots > TMP_MAX_SLOTS ? TMP_MAX_SLOTS : nslots;
	for (int k = 0; k < t->nslots; k++) {
		t->slot[k] = mkconst(L, 0, 64);
	}
	t->name = afmt(L, "ts%d", L->ntmps + 1);
	return L->ntmps++;
}

// Gives the temporary a real variable (initialised from its folded slots); returns its name.
const char *materialize(Lifter *L, int tmp) {
	if (tmp < 0 || tmp >= L->ntmps) {
		return "__bad_temp";
	}
	TempStruct *t = &L->tmps[tmp];
	if (t->materialized) {
		return t->name;
	}
	t->materialized = 1;
	declare(L, afmt(L, "%s[%d]", t->name, t->nslots));
	emit(L, 0, afmt(L, "%s = {%s};", t->name, render_list(L, t->slot, t->nslots, 0)));
	return t->name;
}

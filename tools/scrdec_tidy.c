// scrdec: tidy lifted statements before printing.
//
// Hash boxes: a one-slot struct built around a constant compiles to
//     lA = K;  tsN = {0};  lB = &tsN;  lB->u32_0 = lA;  ...  use(tsN)
// or, through a setter function (body `a0->u32_0 = a1;`), to
//     tsN = {0};  setter(&tsN, K);  ...  use(tsN)
// which is just use(K). The rewrite is applied only when the stored value cannot change between the
// box and the use: a constant, or a local assigned once earlier in the block and read nowhere else
// (it then stays and is used directly); lB is used nowhere else; and tsN has exactly one later plain
// use in the same block.
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "scrdec_lift.h"

#define MAX_IDENT TIDY_MAX_IDENT

static int ident_char(char c) { return isalnum((uint8_t)c) || c == '_'; }

// Occurrences of `name` as a whole identifier in `text`.
int tidy_count_in(const char *text, const char *name) {
	if (!text) {
		return 0;
	}
	int n = 0;
	size_t len = strlen(name);
	for (const char *p = strstr(text, name); p; p = strstr(p + 1, name)) {
		if ((p == text || !ident_char(p[-1])) && !ident_char(p[len])) {
			n++;
		}
	}
	return n;
}

// Occurrences of `name` anywhere in the function: statements, branch conditions, switch values and
// values left on the stack at block exits.
static int count_uses(const Lifter *L, const char *name) {
	int n = 0;
	for (int b = 0; b < L->f->nblocks; b++) {
		const BlockOut *bo = &L->bo[b];
		for (int i = 0; i < bo->nstmts; i++) {
			n += tidy_count_in(bo->stmts[i].text, name);
		}
		n += tidy_count_in(bo->cond_taken, name) + tidy_count_in(bo->cond_fall, name) + tidy_count_in(bo->switch_expr, name);
		for (int k = 0; k < bo->exit_h; k++) {
			n += tidy_count_in(bo->exit_stack[k].s, name);
		}
	}
	return n;
}

// A literal: integer, hex or float constant, optionally followed by a /* comment */.
static int is_constant(const char *s) {
	const char *p = s;
	if (*p == '-') {
		p++;
	}
	if (!isdigit((uint8_t)*p)) {
		return 0;
	}
	while (isalnum((uint8_t)*p) || *p == '.') {
		p++;
	}
	if (!*p) {
		return 1;
	}
	return !strncmp(p, " /*", 3) && strstr(p, "*/") && !strstr(p, "*/")[2];
}

// For a statement "<name> = <rest>;", points rest at <rest> (rest_len bytes); returns 0 for other shapes.
static int split_assign(const char *stmt, const char *name, const char **rest, size_t *rest_len) {
	size_t n = strlen(name), len = strlen(stmt);
	if (strncmp(stmt, name, n) || strncmp(stmt + n, " = ", 3) || len < n + 4 || stmt[len - 1] != ';') {
		return 0;
	}
	*rest = stmt + n + 3;
	*rest_len = len - n - 4;
	return 1;
}

// Reads a variable name of the form <prefix><digits> at the start of s.
int tidy_read_var(const char *s, const char *prefix, char *out) {
	size_t n = strlen(prefix);
	if (strncmp(s, prefix, n) || !isdigit((uint8_t)s[n])) {
		return 0;
	}
	size_t k = n;
	while (isdigit((uint8_t)s[k]) && k < MAX_IDENT - 1) {
		k++;
	}
	memcpy(out, s, k);
	out[k] = 0;
	return (int)k;
}

// The one plain use of `ts` (not followed by '.', '[' or '-') in stmts after `from`, or -1.
static int single_plain_use(const BlockOut *bo, int from, const char *ts) {
	int found = -1;
	size_t len = strlen(ts);
	for (int i = from; i < bo->nstmts; i++) {
		const char *text = bo->stmts[i].text;
		for (const char *p = strstr(text, ts); p; p = strstr(p + 1, ts)) {
			if ((p > text && ident_char(p[-1])) || ident_char(p[len])) {
				continue;
			}
			if (p[len] == '.' || p[len] == '[' || p[len] == '-' || found >= 0) {
				return -1;
			}
			found = i;
		}
	}
	return found;
}

const char *tidy_replace_ident(Lifter *L, const char *text, const char *name, const char *with) {
	size_t len = strlen(name);
	for (const char *p = strstr(text, name); p; p = strstr(p + 1, name)) {
		if ((p > text && ident_char(p[-1])) || ident_char(p[len])) {
			continue;
		}
		return afmt(L, "%.*s%s%s", (int)(p - text), text, with, p + len);
	}
	return text;
}

// Drops "<ts>[1]" from the declared temporaries.
static void undeclare(Lifter *L, const char *ts) {
	if (!L->decl) {
		return;
	}
	char item[MAX_IDENT + 4];
	snprintf(item, sizeof(item), "%s[1]", ts);
	size_t n = strlen(item);
	for (char *p = strstr(L->decl, item); p; p = strstr(p + 1, item)) {
		int starts = p == L->decl || (p >= L->decl + 2 && p[-2] == ',' && p[-1] == ' ');
		if (!starts || (p[n] && p[n] != ',')) {
			continue;
		}
		char *from = p, *to = p + n;
		if (*to == ',') {
			to += 2; // ", " after the item
		} else if (from > L->decl) {
			from -= 2; // last item: drop the ", " before it
		}
		memmove(from, to, strlen(to) + 1);
		L->decl_len = strlen(L->decl);
		return;
	}
}

/* What replaces the box at its use: a constant K stored directly; for a local lA assigned once earlier
 * in the block and used nowhere else, its constant (the assignment is then dropped via *def) or else
 * lA itself (the assignment stays). Returns NULL when neither holds. */
static const char *box_constant(Lifter *L, BlockOut *bo, int box, const char *value, size_t value_len, int *def) {
	char text[256];
	if (value_len >= sizeof(text)) {
		return NULL;
	}
	memcpy(text, value, value_len);
	text[value_len] = 0;
	*def = -1;
	if (is_constant(text)) {
		return afmt(L, "%s", text);
	}
	char local[MAX_IDENT];
	if (tidy_read_var(text, "l", local) != (int)value_len || count_uses(L, local) != 2) {
		return NULL;
	}
	for (int i = box - 1; i >= 0; i--) {
		const char *rest;
		size_t rest_len;
		if (!bo->stmts[i].text || !split_assign(bo->stmts[i].text, local, &rest, &rest_len)) {
			continue;
		}
		const char *k = afmt(L, "%.*s", (int)rest_len, rest);
		if (!is_constant(k)) {
			return afmt(L, "%s", local);
		}
		*def = i;
		return k;
	}
	return NULL;
}

// ---- setters: functions whose whole body is `a0->u32_0 = a1;` (found by their bytecode)

enum { OP_PUSH_LOCAL_VEC = 8, OP_STORE_U32_AT = 115 };

static uint64_t *g_setters; // prog index << 32 | function offset, sorted
static size_t g_nsetters;

static int is_setter_body(const Insn *in, int n) {
	return n == 4 && in[0].op == OP_ENTER && in[1].op == OP_PUSH_LOCAL_VEC && in[1].len == 2 &&
	       in[1].o[0] == 0 && in[1].o[1] == 2 && in[2].op == OP_STORE_U32_AT && in[2].len == 1 &&
	       in[2].o[0] == 0 && in[3].op == OP_RETURN;
}

static int cmp_u64(const void *a, const void *b) {
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return x < y ? -1 : x > y;
}

void tidy_find_setters(void) {
	for (int prog = 0; prog < g_nprogs; prog++) {
		Insn *ins;
		int nins = decode_all(&g_progs[prog], &ins);
		if (nins < 0) {
			continue;
		}
		int *starts;
		int nf = func_split(prog, ins, nins, &starts);
		for (int k = 0; k < nf; k++) {
			int end = k + 1 < nf ? starts[k + 1] : nins;
			if (!is_setter_body(ins + starts[k], end - starts[k])) {
				continue;
			}
			g_setters = realloc(g_setters, (g_nsetters + 1) * sizeof(uint64_t));
			g_setters[g_nsetters++] = (uint64_t)prog << 32 | ins[starts[k]].pos;
		}
		free(starts);
		free(ins);
	}
	qsort(g_setters, g_nsetters, sizeof(uint64_t), cmp_u64);
	printf("setter functions: %zu\n", g_nsetters);
}

// Whether call text "func_X" (own program) or "<script>::func_X" names a setter.
static int is_setter_call(int own_prog, const char *callee, size_t len) {
	const char *sep = memchr(callee, ':', len);
	int prog = own_prog;
	if (sep) {
		prog = -1;
		for (int i = 0; i < g_nprogs; i++) {
			if (strlen(g_progs[i].ident) == (size_t)(sep - callee) && !strncmp(g_progs[i].ident, callee, sep - callee)) {
				prog = i;
				break;
			}
		}
		callee = sep + 2;
	}
	if (prog < 0 || strncmp(callee, "func_", 5)) {
		return 0;
	}
	uint64_t key = (uint64_t)prog << 32 | strtoul(callee + 5, NULL, 16);
	return bsearch(&key, g_setters, g_nsetters, sizeof(uint64_t), cmp_u64) != NULL;
}

// ---- hash boxes

// The value a box built at statement i stores, in either shape:
//   tsN = {0};  lB = &tsN;  lB->u32_0 = X;     (consumes 3 statements, lB used nowhere else)
//   tsN = {0};  setter(&tsN, X);               (consumes 2 statements)
static int box_value(Lifter *L, BlockOut *bo, int i, const char *ts, const char **value, size_t *len) {
	const char *s1 = bo->stmts[i + 1].text;
	const char *open = strstr(s1, "(&");
	size_t tlen = strlen(ts);
	if (open && !strncmp(open + 2, ts, tlen) && !strncmp(open + 2 + tlen, ", ", 2) &&
	    is_setter_call(L->f->prog, s1, (size_t)(open - s1))) {
		*value = open + 4 + tlen;
		*len = strlen(*value);
		if (*len < 2 || strcmp(*value + *len - 2, ");")) {
			return 0;
		}
		*len -= 2;
		return 2;
	}
	char ptr[MAX_IDENT];
	int n = tidy_read_var(s1, "l", ptr);
	if (!n || strncmp(s1 + n, " = &", 4) || strncmp(s1 + n + 4, ts, tlen) || strcmp(s1 + n + 4 + tlen, ";")) {
		return 0;
	}
	const char *s2 = i + 2 < bo->nstmts ? bo->stmts[i + 2].text : NULL;
	if (!s2 || !split_assign(s2, afmt(L, "%s->u32_0", ptr), value, len) || count_uses(L, ptr) != 2) {
		return 0;
	}
	return 3;
}

// Tries the hash box whose "tsN = {0};" is statement i; returns 1 if rewritten.
static int tidy_box(Lifter *L, BlockOut *bo, int i) {
	char ts[MAX_IDENT];
	const char *s0 = bo->stmts[i].text;
	int n = tidy_read_var(s0, "ts", ts);
	if (!n || strcmp(s0 + n, " = {0};")) {
		return 0;
	}
	const char *value;
	size_t value_len;
	int used = box_value(L, bo, i, ts, &value, &value_len);
	if (!used || count_uses(L, ts) != 3) {
		return 0;
	}
	int use = single_plain_use(bo, i + used, ts), def;
	const char *k = use < 0 ? NULL : box_constant(L, bo, i, value, value_len, &def);
	if (!k) {
		return 0;
	}
	bo->stmts[use].text = tidy_replace_ident(L, bo->stmts[use].text, ts, k);
	for (int j = i; j < i + used; j++) {
		bo->stmts[j].text = NULL;
	}
	if (def >= 0) {
		bo->stmts[def].text = NULL;
	}
	undeclare(L, ts);
	return 1;
}

void tidy_compact(BlockOut *bo) {
	int j = 0;
	for (int i = 0; i < bo->nstmts; i++) {
		if (bo->stmts[i].text) {
			bo->stmts[j++] = bo->stmts[i];
		}
	}
	bo->nstmts = j;
}

void tidy_hash_boxes(Lifter *L) {
	for (int b = 0; b < L->f->nblocks; b++) {
		BlockOut *bo = &L->bo[b];
		if (!bo->lifted) {
			continue;
		}
		int changed = 0;
		for (int i = 0; i + 1 < bo->nstmts; i++) {
			if (bo->stmts[i].text && bo->stmts[i + 1].text) {
				changed |= tidy_box(L, bo, i);
			}
		}
		if (changed) {
			tidy_compact(bo);
		}
	}
}

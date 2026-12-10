// scrdec: inline single-use locals and simplify what that exposes.
//
// The compiler routes most values through frame locals, so a field test reads
//     l95 = a0->u64_8->u64_290;  l96 = BIT(5);  if ((l95 & l96) == l96)
// and a flag set reads
//     l97 = a0->u64_8 + 0x290;  l97->u64_0 = l97->u64_0 | BIT(10);
// A local assigned once and used once in the same block, or in a successor only that block reaches,
// is replaced by its value at the use when the value cannot change in between: it calls nothing, and if it reads memory, only other such local
// assignments lie between. A local assigned and never used, with a value that calls nothing, is
// dropped. Throughout, (p + 0xN)->t_M folds to p->t_(N+M) and (&lK)->f to lK.f; at the end "x = x | v"
// prints as "x |= v" and a single-bit test (x & BIT(n)) != BIT(n) as !(x & BIT(n)); the == form becomes
// (x & BIT(n)) where it is a truth test (tidy_bit_test, also used when printing conditions).
#include <ctype.h>
#include <regex.h>
#include <stdlib.h>
#include <string.h>

#include "scrdec_lift.h"

#define MAX_PASSES 4
#define MAX_REFS 16
#define SLOT_BYTES 8
#define ADDRESS_REACH 16 // slots a struct passed by address may span when its size is not known

static int ident_char(char c) { return isalnum((uint8_t)c) || c == '_'; }

/* Locals reachable through memory: "&lK" and "lK.t_OFF" field accesses. A struct passed by address is
 * filled slot by slot through locals that are written but never read by name, so "&lK" covers lK and
 * the following locals through the first one read by name (memset(&lK, 0, S) covers exactly S bytes);
 * "lK.t_OFF" covers the slots up to OFF. Their stores and reads can be invisible in the text, so they
 * are never inlined or dropped. */
static unsigned char *g_aliased;
static int *g_reads;    // mentions of each local other than "lK = ..." at a statement start
static int *g_mentions; // all mentions of each local, kept current as locals are inlined or dropped
static int g_naliased;

static void mark(int from, int to) {
	for (int k = from < 0 ? 0 : from; k <= to && k < g_naliased; k++) {
		g_aliased[k] = 1;
	}
}

// Adds weight to table[K] for each "lK" in s, except a definition at its start when skip_def.
static void count_locals_in(const char *s, int *table, int weight, int skip_def) {
	for (const char *p = s ? strchr(s, 'l') : NULL; p; p = strchr(p + 1, 'l')) {
		if (!isdigit((uint8_t)p[1]) || (p > s && ident_char(p[-1]))) {
			continue;
		}
		char *end;
		long k = strtol(p + 1, &end, 10);
		int is_def = p == s && !strncmp(end, " = ", 3);
		if (!ident_char(*end) && k >= 0 && k < g_naliased && !(skip_def && is_def)) {
			table[k] += weight;
		}
	}
}

// Every local mention in the function. A branch condition and its stored negation count once.
static int g_printed_reads_only; // count reads in printed text only (not block exit values)

static void count_locals(const Lifter *L, int *table, int skip_def) {
	memset(table, 0, sizeof(int) * (size_t)g_naliased);
	for (int b = 0; b < L->f->nblocks; b++) {
		const BlockOut *bo = &L->bo[b];
		for (int i = 0; i < bo->nstmts; i++) {
			count_locals_in(bo->stmts[i].text, table, 1, skip_def);
		}
		count_locals_in(bo->cond_taken, table, 1, skip_def);
		count_locals_in(bo->switch_expr, table, 1, skip_def);
		for (int k = 0; k < bo->exit_h && !(skip_def && g_printed_reads_only); k++) {
			count_locals_in(bo->exit_stack[k].s, table, 1, skip_def);
		}
	}
}

// From lK up to and including the first later local read by name (it may be the struct's last
// slot), at most ADDRESS_REACH slots.
static int struct_end(int k) {
	int j = k + 1;
	while (j < g_naliased && j - k < ADDRESS_REACH && !g_reads[j]) {
		j++;
	}
	return j;
}

// Bytes a field covers, from its type prefix: u8/s16/u32/u64 (bits), blkN (bytes), ref; others 16.
static long field_bytes(const char *field) {
	const char *p = field;
	while (isalpha((uint8_t)*p)) {
		p++;
	}
	long n = strtol(p, NULL, 10);
	if (!strncmp(field, "ref_", 4)) {
		return SLOT_BYTES;
	}
	if (!strncmp(field, "blk", 3) && n > 0) {
		return n;
	}
	if (strchr("us", field[0]) && p == field + 1 && n >= 8 && n <= 64) {
		return n / 8;
	}
	return 2 * SLOT_BYTES;
}

static int g_skip_memsets, g_skip_fields; // leave memset targets / field reads out of the marks

static void mark_aliases_in(const char *s) {
	for (const char *p = s ? strchr(s, 'l') : NULL; p; p = strchr(p + 1, 'l')) {
		if (!isdigit((uint8_t)p[1]) || (p > s && ident_char(p[-1]))) {
			continue;
		}
		char *end;
		long k = strtol(p + 1, &end, 10);
		if (p > s && p[-1] == '&') {
			long bytes = 0;
			const char *call = p - 8;
			if (call >= s && !strncmp(call, "memset(&", 8) && !strncmp(end, ", 0, ", 5)) {
				bytes = strtol(end + 5, NULL, 0);
			}
			if (g_skip_memsets && bytes > 0) {
				continue;
			}
			mark((int)k, bytes > 0 ? (int)k + (int)((bytes + SLOT_BYTES - 1) / SLOT_BYTES) - 1 : struct_end((int)k));
		} else if (*end == '.' && !g_skip_fields) {
			const char *us = strchr(end, '_');
			long off = us ? strtol(us + 1, NULL, 16) : 0;
			mark((int)k, (int)(k + (off + field_bytes(end + 1) - 1) / SLOT_BYTES));
		}
	}
}

static void find_aliased(const Lifter *L) {
	g_naliased = (L->max_local > L->f->nlocals ? L->max_local : L->f->nlocals) + ADDRESS_REACH + 1;
	g_aliased = realloc(g_aliased, (size_t)g_naliased);
	memset(g_aliased, 0, (size_t)g_naliased);
	g_reads = realloc(g_reads, sizeof(int) * (size_t)g_naliased);
	g_mentions = realloc(g_mentions, sizeof(int) * (size_t)g_naliased);
	count_locals(L, g_reads, 1);
	count_locals(L, g_mentions, 0);
	for (int b = 0; b < L->f->nblocks; b++) {
		const BlockOut *bo = &L->bo[b];
		for (int i = 0; i < bo->nstmts; i++) {
			mark_aliases_in(bo->stmts[i].text);
		}
		mark_aliases_in(bo->cond_taken);
		mark_aliases_in(bo->switch_expr);
		for (int k = 0; k < bo->exit_h; k++) {
			mark_aliases_in(bo->exit_stack[k].s);
		}
	}
}

/* Slots a call can reach: "&lK" other than a memset's, covering lK through the first later local read
 * by name. Returns the number of slots; *out stays valid until the next tidy call. */
int tidy_escaped_slots(const Lifter *L, const unsigned char **out) {
	g_skip_memsets = g_skip_fields = g_printed_reads_only = 1; // as a reader of the output sees it
	find_aliased(L);
	g_skip_memsets = g_skip_fields = g_printed_reads_only = 0;
	*out = g_aliased;
	return g_naliased;
}

static int is_aliased(const char *name) {
	long k = strtol(name + 1, NULL, 10);
	return k < 0 || k >= g_naliased || g_aliased[k];
}

// Index of local "lK"; is_aliased has already rejected names outside the tables.
static int local_index(const char *name) { return (int)strtol(name + 1, NULL, 10); }

// The first len chars of v call something: a '(' outside comments after an identifier other than BIT.
int tidy_has_call(const char *v, size_t len) {
	for (const char *p = v; p < v + len && *p; p++) {
		if (p[0] == '/' && p[1] == '*') {
			const char *end = strstr(p + 2, "*/");
			if (!end) {
				return 1;
			}
			p = end + 1;
			continue;
		}
		if (*p != '(' || p == v || !ident_char(p[-1])) {
			continue;
		}
		if (p - v < 3 || strncmp(p - 3, "BIT", 3) || (p - v > 3 && ident_char(p[-4]))) {
			return 1;
		}
	}
	return 0;
}

static int calls_nothing(const char *v) {
	int side_effect = strstr(v, "new ") || strstr(v, "++") || strstr(v, "--") || strstr(v, " = ");
	return !side_effect && !tidy_has_call(v, strlen(v));
}

/* The value reads memory: a field, an element, a static, or a local whose address is taken (a call
 * can change it through that address). */
static int reads_memory(const char *v) {
	if (strstr(v, "->") || strchr(v, '[') || strstr(v, "s_")) {
		return 1;
	}
	for (const char *p = strchr(v, 'l'); p; p = strchr(p + 1, 'l')) {
		if ((p == v || !ident_char(p[-1])) && isdigit((uint8_t)p[1]) && is_aliased(p)) {
			return 1;
		}
	}
	return 0;
}

// Variables (a/l/t/ts/ph names) the value refers to.
static int value_refs(const char *v, char refs[][TIDY_MAX_IDENT]) {
	int n = 0;
	for (const char *p = v; *p && n < MAX_REFS; p++) {
		if ((p > v && ident_char(p[-1])) || !strchr("altp", *p)) {
			continue;
		}
		int k = 0;
		while (ident_char(p[k]) && k < TIDY_MAX_IDENT - 1) {
			k++;
		}
		int digit = 0;
		for (int j = 1; j < k; j++) {
			digit |= isdigit((uint8_t)p[j]);
		}
		if (k > 1 && digit && !ident_char(p[k])) {
			memcpy(refs[n], p, (size_t)k);
			refs[n++][k] = 0;
		}
		p += k > 0 ? k - 1 : 0;
	}
	return n;
}

// " op= " for an arithmetic or bitwise op (not a comparison such as " <= ").
static int is_compound_op(const char *p) {
	static const char *const ops[] = {" += ", " -= ", " *= ", " /= ", " %= ", " &= ", " |= ", " ^= ", " <<= ", " >>= "};
	for (size_t k = 0; k < sizeof(ops) / sizeof(ops[0]); k++) {
		if (!strncmp(p, ops[k], strlen(ops[k]))) {
			return 1;
		}
	}
	return 0;
}

// The statement assigns, increments or takes the address of the variable.
int tidy_writes_name(const char *stmt, const char *name) {
	size_t len = strlen(name);
	const char *tuple_end = stmt[0] == '{' ? strstr(stmt, "} = ") : NULL;
	for (const char *p = strstr(stmt, name); p; p = strstr(p + 1, name)) {
		if ((p > stmt && ident_char(p[-1])) || ident_char(p[len])) {
			continue;
		}
		const char *after = p + len;
		int assigned = (p == stmt && !strncmp(after, " = ", 3)) || is_compound_op(after);
		int stepped = !strncmp(after, "++", 2) || !strncmp(after, "--", 2) ||
		              (p - stmt >= 2 && (!strncmp(p - 2, "++", 2) || !strncmp(p - 2, "--", 2)));
		int address = p > stmt && p[-1] == '&' && (p - stmt < 2 || p[-2] != '&');
		if (assigned || stepped || address || (tuple_end && p < tuple_end)) {
			return 1;
		}
	}
	return 0;
}

static int touches(const char *stmt, char refs[][TIDY_MAX_IDENT], int nrefs) {
	for (int r = 0; r < nrefs; r++) {
		if (tidy_writes_name(stmt, refs[r])) {
			return 1;
		}
	}
	return 0;
}

// Offset of the first whole-identifier occurrence of name in text, or -1.
static long first_occurrence(const char *text, const char *name) {
	size_t len = strlen(name);
	for (const char *p = strstr(text, name); p; p = strstr(p + 1, name)) {
		if ((p == text || !ident_char(p[-1])) && !ident_char(p[len])) {
			return p - text;
		}
	}
	return -1;
}

// Reading the value at its use in text happens before anything in text is called.
static int read_before_calls(const char *text, const char *name) {
	long at = text ? first_occurrence(text, name) : -1;
	return at < 0 || !tidy_has_call(text, (size_t)at);
}

// A statement that only assigns a local from a value that calls nothing.
static int is_quiet_local_store(const char *stmt) {
	char local[TIDY_MAX_IDENT];
	int n = tidy_read_var(stmt, "l", local);
	return n && !strncmp(stmt + n, " = ", 3) && calls_nothing(stmt + n + 3);
}

// Printable as an operand without parentheses: a constant, BIT(n), or a name with field accesses.
static int is_atomic(const char *v) {
	static regex_t re;
	static int ready;
	if (!ready) {
		regcomp(&re,
		        "^(BIT\\([0-9]+\\)|-?[0-9][0-9a-fx.]*[a-z]*|[A-Za-z_][A-Za-z0-9_]*(->[A-Za-z0-9_]+|\\.[A-Za-z0-9_]+|"
		        "\\[[^][]*\\])*)( /\\*[^*]*\\*/)?$",
		        REG_EXTENDED | REG_NOSUB);
		ready = 1;
	}
	return regexec(&re, v, 0, NULL, 0) == 0;
}

// The parenthesis at p groups an expression: it does not follow a name, a call or an index.
static int grouping_paren(const char *text, const char *p) {
	return p == text || (!ident_char(p[-1]) && p[-1] != ')' && p[-1] != ']');
}

// One "(P + 0xN)->t_M" -> "P->t_(N+M)" (fields are named by byte offset) or "(&lK)->f" -> "lK.f" (also
// for tsK) at or
// after `from`; NULL if there is none.
static const char *fold_one(Lifter *L, const char *text, const char **from) {
	static regex_t offset, address;
	static int ready;
	if (!ready) {
		regcomp(&offset,
		        "\\(([A-Za-z_][A-Za-z0-9_]*((->|\\.)[A-Za-z0-9_]+|\\[[^][]*\\])*) \\+ 0x([0-9a-f]+)\\)->([a-z]+[0-9]*)_([0-9a-f]+)",
		        REG_EXTENDED);
		regcomp(&address, "\\(&((l|ts)[0-9]+)\\)->", REG_EXTENDED);
		ready = 1;
	}
	regmatch_t m[7], a[3];
	const char *p = *from;
	int has_offset = regexec(&offset, p, 7, m, 0) == 0, has_address = regexec(&address, p, 3, a, 0) == 0;
	if (!has_offset && !has_address) {
		return NULL;
	}
	if (has_offset && (!has_address || m[0].rm_so < a[0].rm_so)) {
		const char *at = p + m[0].rm_so, *end = p + m[0].rm_eo;
		*from = at + 1;
		if (!grouping_paren(text, at) || ident_char(*end)) {
			return text;
		}
		long sum = strtol(p + m[4].rm_so, NULL, 16) + strtol(p + m[6].rm_so, NULL, 16);
		return afmt(L, "%.*s%.*s->%.*s_%lx%s", (int)(at - text), text, m[1].rm_eo - m[1].rm_so, p + m[1].rm_so,
		            m[5].rm_eo - m[5].rm_so, p + m[5].rm_so, sum, end);
	}
	const char *at = p + a[0].rm_so;
	*from = at + 1;
	if (!grouping_paren(text, at)) {
		return text;
	}
	return afmt(L, "%.*s%.*s.%s", (int)(at - text), text, a[1].rm_eo - a[1].rm_so, p + a[1].rm_so, p + a[0].rm_eo);
}

static const char *fold_fields(Lifter *L, const char *text) {
	if (!text || !strstr(text, ")->")) {
		return text;
	}
	const char *from = text;
	for (const char *next; (next = fold_one(L, text, &from)) != NULL;) {
		if (next != text) {
			text = next; // restart: a fold can expose another around it
			from = text;
		}
	}
	return text;
}

// The use text with the local replaced by its value, in parentheses unless the value is atomic.
static const char *substitute(Lifter *L, const char *text, const char *name, const char *value) {
	size_t len = strlen(name);
	for (const char *p = strstr(text, name); p; p = strstr(p + 1, name)) {
		if ((p > text && ident_char(p[-1])) || ident_char(p[len])) {
			continue;
		}
		const char *v = is_atomic(value) ? value : afmt(L, "(%s)", value);
		return fold_fields(L, afmt(L, "%.*s%s%s", (int)(p - text), text, v, p + len));
	}
	return text;
}

/* Straight-line code a definition reaches: the rest of its block (with its condition or switch
 * value), then possibly a successor whose only predecessor is that block, so whenever the successor
 * runs the value came from this definition. */
typedef struct {
	BlockOut *bo;
	int first;       // first statement after the definition (0 in the successor)
	int last_stmt;   // last statement reading the local, -1 if none
	int in_cond, in_switch;
} Segment;

typedef struct {
	Segment seg[2];
	int nseg;
	int nlocations;  // statements, conditions and switch values reading the local
} Reach;

// Mentions of name in the segment's statements, condition and switch; -1 if one writes it.
static int scan_segment(Segment *g, const char *name, int *nlocations) {
	g->last_stmt = -1;
	int found = 0;
	for (int j = g->first; j < g->bo->nstmts; j++) {
		const char *s = g->bo->stmts[j].text;
		int c = s ? tidy_count_in(s, name) : 0;
		if (!c) {
			continue;
		}
		if (tidy_writes_name(s, name)) {
			return -1;
		}
		found += c;
		g->last_stmt = j;
		(*nlocations)++;
	}
	int cond = tidy_count_in(g->bo->cond_taken, name), sw = tidy_count_in(g->bo->switch_expr, name);
	g->in_cond = cond > 0;
	g->in_switch = sw > 0;
	*nlocations += g->in_cond + g->in_switch;
	return found + cond + sw;
}

// The successor of block b that only b reaches, holding the reads not found in b; NULL if none.
static BlockOut *sole_successor(Lifter *L, int b, Segment *g, const char *name, int missing, int *nlocations) {
	const Block *bl = &L->f->blocks[b];
	if (L->bo[b].merged) {
		return NULL;
	}
	for (int k = 0; k < bl->nsucc; k++) {
		int s = bl->succ[k];
		const Block *sb = &L->f->blocks[s];
		if (s == b || sb->npred != 1 || sb->pred[0] != b || !L->bo[s].lifted || L->bo[s].merged) {
			continue;
		}
		int n = 0;
		*g = (Segment){&L->bo[s], 0, -1, 0, 0};
		if (scan_segment(g, name, &n) == missing) {
			*nlocations += n;
			return g->bo;
		}
	}
	return NULL;
}

/* Fills r with where the local defined at statement i of block b is read; returns 0 when a read lies
 * elsewhere (before i, another block, an exit value) or the local is written again. */
static int find_uses(Lifter *L, int b, int i, const char *name, Reach *r) {
	memset(r, 0, sizeof(*r));
	r->seg[0] = (Segment){&L->bo[b], i + 1, -1, 0, 0};
	r->nseg = 1;
	int found = scan_segment(&r->seg[0], name, &r->nlocations);
	int missing = g_mentions[local_index(name)] - 1 - found;
	if (found < 0 || missing < 0) {
		return 0;
	}
	if (missing == 0) {
		return 1;
	}
	if (!sole_successor(L, b, &r->seg[1], name, missing, &r->nlocations)) {
		return 0;
	}
	r->nseg = 2;
	return 1;
}

// Statements of the segment up to its last read (all of them if a later segment or its end reads).
static int segment_end(const Segment *g, int more) {
	return more || g->in_cond || g->in_switch ? g->bo->nstmts : g->last_stmt;
}

/* Nothing on the way from the definition to the last read can change the value: no statement takes
 * the address of a local or assigns something the value refers to, and for a value that reads memory
 * nothing but local stores lies between. Crossing into a successor also crosses the block's condition
 * or switch value, which must call nothing for such a value. */
static int value_stable(const Reach *r, const char *value) {
	char refs[MAX_REFS][TIDY_MAX_IDENT];
	int nrefs = value_refs(value, refs);
	int memory = reads_memory(value);
	for (int g = 0; g < r->nseg; g++) {
		const Segment *seg = &r->seg[g];
		for (int k = seg->first; k < segment_end(seg, g + 1 < r->nseg); k++) {
			const char *s = seg->bo->stmts[k].text;
			if (s && (strstr(s, "&l") || (memory && !is_quiet_local_store(s)) || touches(s, refs, nrefs))) {
				return 0;
			}
		}
	}
	if (r->nseg == 1) {
		return 1;
	}
	const BlockOut *a = r->seg[0].bo;
	for (const char *t = a->cond_taken ? a->cond_taken : a->switch_expr; t; t = NULL) {
		if (strstr(t, "&l") || (memory && !calls_nothing(t))) {
			return 0;
		}
	}
	return 1;
}

// Every text reading the local reads it before calling anything (for a value that can change).
static int reads_before_calls(const Reach *r, const char *name) {
	for (int g = 0; g < r->nseg; g++) {
		const Segment *seg = &r->seg[g];
		for (int j = seg->first; j <= seg->last_stmt; j++) {
			if (seg->bo->stmts[j].text && !read_before_calls(seg->bo->stmts[j].text, name)) {
				return 0;
			}
		}
		if ((seg->in_cond && !read_before_calls(seg->bo->cond_taken, name)) ||
		    (seg->in_switch && !read_before_calls(seg->bo->switch_expr, name))) {
			return 0;
		}
	}
	return 1;
}

// Ends: each step replaces one occurrence and the value never contains the name.
static const char *substitute_all(Lifter *L, const char *text, const char *name, const char *value) {
	while (text && tidy_count_in(text, name)) {
		text = substitute(L, text, name, value);
	}
	return text;
}

static void substitute_reach(Lifter *L, const Reach *r, const char *name, const char *value) {
	for (int g = 0; g < r->nseg; g++) {
		const Segment *seg = &r->seg[g];
		BlockOut *bo = seg->bo;
		for (int j = seg->first; j <= seg->last_stmt; j++) {
			bo->stmts[j].text = substitute_all(L, bo->stmts[j].text, name, value);
		}
		if (seg->in_cond) {
			bo->cond_taken = substitute_all(L, bo->cond_taken, name, value);
			bo->cond_fall = substitute_all(L, bo->cond_fall, name, value);
		}
		if (seg->in_switch) {
			bo->switch_expr = substitute_all(L, bo->switch_expr, name, value);
		}
	}
}

// A value that may be copied to several reads: a constant, or one variable read as it is.
static int copyable(const char *value) {
	char refs[MAX_REFS][TIDY_MAX_IDENT];
	if (reads_memory(value)) {
		return 0;
	}
	int nrefs = value_refs(value, refs);
	return nrefs == 0 || (nrefs == 1 && !strcmp(refs[0], value));
}

static int inline_local(Lifter *L, int b, int i) {
	BlockOut *bo = &L->bo[b];
	char name[TIDY_MAX_IDENT];
	const char *s = bo->stmts[i].text;
	int n = tidy_read_var(s, "l", name);
	if (!n || strncmp(s + n, " = ", 3) || s[strlen(s) - 1] != ';') {
		return 0;
	}
	const char *value = afmt(L, "%.*s", (int)(strlen(s) - n - 4), s + n + 3);
	if (is_aliased(name) || !calls_nothing(value) || tidy_count_in(value, name)) {
		return 0;
	}
	int k = local_index(name);
	if (g_mentions[k] == 1) { // never read
		count_locals_in(value, g_mentions, -1, 0);
		g_mentions[k] = 0;
		bo->stmts[i].text = NULL;
		return 1;
	}
	char refs[MAX_REFS][TIDY_MAX_IDENT];
	int constant = !reads_memory(value) && value_refs(value, refs) == 0;
	Reach r;
	if (!find_uses(L, b, i, name, &r) || (!copyable(value) && r.nlocations != 1) || !value_stable(&r, value)) {
		return 0;
	}
	// A value that can change was read before the reading statement ran, so it must still be read first.
	if (!constant && !reads_before_calls(&r, name)) {
		return 0;
	}
	substitute_reach(L, &r, name, value);
	// The value's locals now appear once per replaced read instead of once in the definition.
	count_locals_in(value, g_mentions, g_mentions[k] - 2, 0);
	g_mentions[k] = 0;
	bo->stmts[i].text = NULL;
	return 1;
}

// ---- simplifications

// v has no operator outside parentheses, brackets, strings and comments.
static int single_operand(const char *v) {
	int depth = 0;
	for (const char *p = v; *p; p++) {
		if (p[0] == '/' && p[1] == '*') {
			const char *end = strstr(p + 2, "*/");
			if (!end) {
				return 0;
			}
			p = end + 1;
			continue;
		}
		if (*p == '"') {
			p = strchr(p + 1, '"');
			if (!p) {
				return 0;
			}
			continue;
		}
		depth += (*p == '(' || *p == '[') - (*p == ')' || *p == ']');
		if (depth == 0 && *p == ' ') {
			return 0;
		}
	}
	return 1;
}

// "x = x op v;" -> "x op= v;" for | & ^ + - when v is a single operand ("x = x - a + b" stays).
static const char *compound_assign(Lifter *L, const char *s) {
	const char *eq = strstr(s, " = ");
	if (!eq || eq == s || strstr(s, "/*")) {
		return s;
	}
	size_t lhs = (size_t)(eq - s);
	const char *rhs = eq + 3;
	if (strncmp(rhs, s, lhs) || rhs[lhs] != ' ' || !strchr("|&^+-", rhs[lhs + 1]) || rhs[lhs + 2] != ' ') {
		return s;
	}
	const char *v = afmt(L, "%.*s", (int)strlen(rhs + lhs + 3) - 1, rhs + lhs + 3); // without the ';'
	if (!single_operand(v)) {
		return s;
	}
	return afmt(L, "%.*s %c= %s", (int)lhs, s, rhs[lhs + 1], rhs + lhs + 3);
}

static int single_bit(const char *m) {
	if (!strncmp(m, "BIT(", 4)) {
		return 1;
	}
	char *end;
	unsigned long v = strtoul(m, &end, 0);
	return *end == 0 && v && !(v & (v - 1));
}

/* "(x & m) != m" -> "!(x & m)" for a single-bit mask m when that is the whole expression e (both are 0
 * or 1), and in a truth context also "(x & m) == m" -> "(x & m)" (a value would change from 1 to m). */
const char *tidy_bit_test(Lifter *L, const char *e, int truth_context) {
	static regex_t re;
	static int ready;
	if (!ready) {
		regcomp(&re,
		        "^\\(([A-Za-z_][A-Za-z0-9_>.-]*(\\[[^][]*\\])*[A-Za-z0-9_>.-]*) & (BIT\\([0-9]+\\)|[0-9]+)\\) ([!=])= "
		        "(BIT\\([0-9]+\\)|[0-9]+)$",
		        REG_EXTENDED);
		ready = 1;
	}
	regmatch_t m[6];
	if (regexec(&re, e, 6, m, 0)) {
		return e;
	}
	int mlen = m[3].rm_eo - m[3].rm_so;
	const char *mask = afmt(L, "%.*s", mlen, e + m[3].rm_so);
	if (!single_bit(mask) || m[5].rm_eo - m[5].rm_so != mlen || strncmp(e + m[5].rm_so, mask, (size_t)mlen)) {
		return e;
	}
	int neg = e[m[4].rm_so] == '!';
	if (!neg && !truth_context) {
		return e;
	}
	return afmt(L, "%s(%.*s & %s)", neg ? "!" : "", m[1].rm_eo - m[1].rm_so, e + m[1].rm_so, mask);
}

// "x = C ? a : b;" with a bit test C.
static const char *ternary_bit_test(Lifter *L, const char *s) {
	const char *eq = strstr(s, " = ");
	const char *q = eq ? strstr(eq + 3, " ? ") : NULL;
	if (!q) {
		return s;
	}
	const char *c = afmt(L, "%.*s", (int)(q - eq - 3), eq + 3);
	const char *t = tidy_bit_test(L, c, 1);
	return t == c ? s : afmt(L, "%.*s%s%s", (int)(eq + 3 - s), s, t, q);
}

#define DECIMAL_BITS 20 // BIT(n) used as a number prints in decimal below this, hex above

// The operator token ending just before p (spaces skipped): "|=", "&", "(", ... ; "" at the start.
static const char *token_before(const char *text, const char *p, char out[4]) {
	while (p > text && p[-1] == ' ') {
		p--;
	}
	int n = 0;
	while (p > text && n < 3 && strchr("+-*/%<>=!&|^~(,[?:", p[-1])) {
		p--;
		n++;
	}
	memcpy(out, p, (size_t)n);
	out[n] = 0;
	return p;
}

// BIT(n) at p is used as a number: a call argument or index, or an arithmetic or comparison operand,
// with no bitwise operator on its right and not the second half of a mask test "(x & m) == m".
static int bit_used_as_number(const char *text, const char *p, size_t bit_len) {
	const char *after = p + bit_len;
	while (*after == ' ' || *after == ')') {
		after++;
	}
	if ((after[0] == '&' && after[1] != '&') || (after[0] == '|' && after[1] != '|') || after[0] == '^') {
		return 0;
	}
	char tok[4];
	const char *at = token_before(text, p, tok);
	if (!strcmp(tok, "(")) {
		return at > text && (ident_char(at[-1]) || at[-1] == ')' || at[-1] == ']'); // a call's argument
	}
	if (!strcmp(tok, "==") || !strcmp(tok, "!=")) { // keep the m of "(x & m) == m"
		const char *lhs_end = at;
		while (lhs_end > text && lhs_end[-1] == ' ') {
			lhs_end--;
		}
		const char *mask = lhs_end - 1 - (long)bit_len;
		return !(mask >= text && lhs_end[-1] == ')' && !strncmp(mask, p, bit_len));
	}
	static const char *const numeric[] = {",", "[", "+", "-", "*", "/", "%", "<<", ">>", "<", ">", "<=", ">="};
	for (size_t k = 0; k < sizeof(numeric) / sizeof(numeric[0]); k++) {
		if (!strcmp(tok, numeric[k])) {
			return 1;
		}
	}
	return 0;
}

// BIT(n) -> its value where it is used as a number (op 51 pushes any power of two).
static const char *bit_numbers(Lifter *L, const char *text) {
	for (const char *p = strstr(text, "BIT("); p; p = strstr(p + 1, "BIT(")) {
		char *end;
		long n = strtol(p + 4, &end, 10);
		if ((p > text && ident_char(p[-1])) || *end != ')' || n < 0 || n > 63 ||
		    !bit_used_as_number(text, p, (size_t)(end + 1 - p))) {
			continue;
		}
		unsigned long long v = 1ull << n;
		const char *num = n < DECIMAL_BITS ? afmt(L, "%llu", v) : afmt(L, "0x%llx", v);
		size_t at = (size_t)(p - text);
		text = afmt(L, "%.*s%s%s", (int)at, text, num, end + 1);
		p = text + at;
	}
	return text;
}

static void simplify(Lifter *L, BlockOut *bo) {
	for (int i = 0; i < bo->nstmts; i++) {
		if (bo->stmts[i].text) {
			bo->stmts[i].text = bit_numbers(L, ternary_bit_test(L, compound_assign(L, bo->stmts[i].text)));
		}
	}
	if (bo->cond_taken) {
		bo->cond_taken = bit_numbers(L, tidy_bit_test(L, bo->cond_taken, 0)); // also used as a value (ph = cond)
	}
	if (bo->cond_fall) {
		bo->cond_fall = bit_numbers(L, tidy_bit_test(L, bo->cond_fall, 0));
	}
	if (bo->switch_expr) {
		bo->switch_expr = bit_numbers(L, bo->switch_expr);
	}
}

static void inline_block(Lifter *L, int b) {
	BlockOut *bo = &L->bo[b];
	for (int pass = 0, changed = 1; changed && pass < MAX_PASSES; pass++) {
		changed = 0;
		for (int i = 0; i < bo->nstmts; i++) {
			if (bo->stmts[i].text) {
				changed |= inline_local(L, b, i);
			}
		}
		tidy_compact(bo);
	}
}

// Simplifying drops local mentions ("x = x | v" -> "x |= v"), so it runs after all inlining, which
// relies on the mention counts.
static void fold_block(Lifter *L, BlockOut *bo) {
	for (int i = 0; i < bo->nstmts; i++) {
		bo->stmts[i].text = fold_fields(L, bo->stmts[i].text);
	}
	bo->cond_taken = fold_fields(L, bo->cond_taken);
	bo->cond_fall = fold_fields(L, bo->cond_fall);
	bo->switch_expr = fold_fields(L, bo->switch_expr);
}

void tidy_locals(Lifter *L) {
	for (int b = 0; b < L->f->nblocks; b++) {
		if (L->bo[b].lifted) {
			fold_block(L, &L->bo[b]);
		}
	}
	find_aliased(L);
	for (int b = 0; b < L->f->nblocks; b++) {
		if (L->bo[b].lifted) {
			inline_block(L, b);
		}
	}
	for (int b = 0; b < L->f->nblocks; b++) {
		if (L->bo[b].lifted) {
			simplify(L, &L->bo[b]);
		}
	}
}

// scrdec: entity handles (two-slot values) as single values.
//
// Handles travel through frame slots: unpacked "{l0, l1} = t1;" and read back as "l0.blk16_0" or as
// the argument pair "l0, l1"; repacked "ts1 = {0, 0}; ts1.blk16_0 = {t8};" to be passed as
// "ts1.s0, ts1.s1"; compared with E21_m4 against a zeroed pair ("memset(&l2, 0, 16)"). Within a
// block, while nothing writes the slots or the value, such reads are replaced by the value
// (NULL_HANDLE for a zeroed pair), a temporary left as a plain copy is replaced by what it copies,
// and E21_m4(a, b) (handle equality: 16,211 of its uses are "E21_m4(h, zero) ? 0 :
// DOES_ENTITY_EXIST(h)") prints as (a == b). The stores left unread are dropped by tidy_locals.
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "scrdec_lift.h"

#define NULL_HANDLE "NULL_HANDLE"
#define PAIR_BYTES 16
#define SLOT_BYTES 8
#define ADDRESS_REACH 16 // slots a struct passed by address may span

typedef struct {
	int nslots;
	const char **pair;   // per first slot: the two-slot value lK, lK+1 hold, or NULL
	unsigned char *zero; // per slot: holds 0
	unsigned char *escaped; // per slot: reachable through an address other than a memset's
	int nts;
	const char **ts;     // per tsN: the value its blk16_0 holds, "" while only zeroed
	int ntemps;
	int *tcount;         // per tN: mentions in the function
	long *active;        // slots and ts indices (as -1 - n) holding a fact
	int nactive;
} Facts;

static int ident_char(char c) { return isalnum((uint8_t)c) || c == '_'; }

// "<prefix><digits>" starting at p as a whole identifier: the number, else -1.
static long var_index(const char *text, const char *p, const char *prefix, const char **end) {
	size_t n = strlen(prefix);
	if ((p > text && ident_char(p[-1])) || strncmp(p, prefix, n) || !isdigit((uint8_t)p[n])) {
		return -1;
	}
	char *e;
	long k = strtol(p + n, &e, 10);
	if (ident_char(*e)) {
		return -1;
	}
	*end = e;
	return k;
}

// A value that stays the same until its own name is written: a variable (a local only if its address
// never escapes, else a call could change it), or NULL_HANDLE.
static int stable_value(const Facts *fx, const char *v) {
	if (!strcmp(v, NULL_HANDLE)) {
		return 1;
	}
	const char *p = v;
	if (!strncmp(p, "ph", 2)) {
		p += 2;
	} else if (*p == 't' || *p == 'a' || *p == 'l') {
		p++;
	} else {
		return 0;
	}
	if (!isdigit((uint8_t)*p)) {
		return 0;
	}
	while (isdigit((uint8_t)*p) || *p == '_') {
		p++;
	}
	if (*p) {
		return 0;
	}
	long k = v[0] == 'l' ? strtol(v + 1, NULL, 10) : -1;
	return k < 0 || (k < fx->nslots && !fx->escaped[k]);
}

// ---- per-function setup

static void count_temps_in(Facts *fx, const char *s) {
	for (const char *p = s ? strchr(s, 't') : NULL; p; p = strchr(p + 1, 't')) {
		const char *end;
		long k = var_index(s, p, "t", &end);
		if (k >= 0 && k < fx->ntemps) {
			fx->tcount[k]++;
		}
	}
}

// Calls fn on every text of the function: statements, conditions, switch values, exit values.
static void each_text(Lifter *L, Facts *fx, void (*fn)(Facts *, const char *)) {
	for (int b = 0; b < L->f->nblocks; b++) {
		const BlockOut *bo = &L->bo[b];
		for (int i = 0; i < bo->nstmts; i++) {
			fn(fx, bo->stmts[i].text);
		}
		fn(fx, bo->cond_taken);
		fn(fx, bo->switch_expr);
		for (int k = 0; k < bo->exit_h; k++) {
			fn(fx, bo->exit_stack[k].s);
		}
	}
}

static int max_index(Lifter *L, const char *prefix) {
	int max = 0;
	for (int b = 0; b < L->f->nblocks; b++) {
		const BlockOut *bo = &L->bo[b];
		for (int i = 0; i < bo->nstmts; i++) {
			const char *s = bo->stmts[i].text;
			for (const char *p = s ? strstr(s, prefix) : NULL; p; p = strstr(p + 1, prefix)) {
				const char *end;
				long k = var_index(s, p, prefix, &end);
				max = k > max && k < 1000000 ? (int)k : max;
			}
		}
	}
	return max + 1;
}

static void facts_init(Lifter *L, Facts *fx) {
	int top = L->max_local > L->f->nlocals ? L->max_local : L->f->nlocals;
	fx->nslots = top + ADDRESS_REACH + 2;
	fx->pair = calloc((size_t)fx->nslots, sizeof(*fx->pair));
	fx->zero = calloc((size_t)fx->nslots, 1);
	fx->escaped = calloc((size_t)fx->nslots, 1);
	fx->nts = max_index(L, "ts");
	fx->ts = calloc((size_t)fx->nts, sizeof(*fx->ts));
	fx->ntemps = max_index(L, "t") + 1;
	fx->tcount = calloc((size_t)fx->ntemps, sizeof(int));
	fx->active = calloc((size_t)(fx->nslots + fx->nts), sizeof(long));
	const unsigned char *escaped;
	int n = tidy_escaped_slots(L, &escaped);
	memcpy(fx->escaped, escaped, (size_t)(n < fx->nslots ? n : fx->nslots));
	each_text(L, fx, count_temps_in);
}

static void facts_free(Facts *fx) {
	free(fx->pair);
	free(fx->zero);
	free(fx->escaped);
	free(fx->ts);
	free(fx->tcount);
	free(fx->active);
}

static void facts_reset(Facts *fx) {
	memset(fx->pair, 0, sizeof(*fx->pair) * (size_t)fx->nslots);
	memset(fx->zero, 0, (size_t)fx->nslots);
	memset(fx->ts, 0, sizeof(*fx->ts) * (size_t)fx->nts);
	fx->nactive = 0;
}

static void activate(Facts *fx, long id) {
	for (int i = 0; i < fx->nactive; i++) {
		if (fx->active[i] == id) {
			return;
		}
	}
	fx->active[fx->nactive++] = id;
}

// ---- reading facts

// The two-slot value lK, lK+1 hold, or NULL.
static const char *pair_value(const Facts *fx, long k) {
	if (k < 0 || k + 1 >= fx->nslots || fx->escaped[k] || fx->escaped[k + 1]) {
		return NULL;
	}
	if (fx->pair[k]) {
		return fx->pair[k];
	}
	return fx->zero[k] && fx->zero[k + 1] ? NULL_HANDLE : NULL;
}

// p lies inside a brace list "{...}" (several slots taken together).
static int in_braces(const char *text, const char *p) {
	int depth = 0;
	for (const char *q = text; q < p; q++) {
		depth += (*q == '{') - (*q == '}');
	}
	return depth > 0;
}

/* The replacement for a read at p (an "l" or "ts" name): "lK.blk16_0", "{lK, lK+1}" (not followed by
 * a field; replaced from its brace, *back = 1), the argument pair "lK, lK+1" outside brace lists,
 * "tsN.s0, tsN.s1" or "tsN.blk16_0". Sets *len to the length replaced from p; NULL if none. */
static const char *read_at(const Facts *fx, const char *text, const char *p, size_t *len, size_t *back) {
	*back = 0;
	const char *end;
	long k = var_index(text, p, "ts", &end);
	if (k >= 0 && k < fx->nts && fx->ts[k] && *fx->ts[k]) {
		char both[64];
		snprintf(both, sizeof(both), ".s0, ts%ld.s1", k);
		if (!strncmp(end, both, strlen(both)) && !ident_char(end[strlen(both)])) {
			*len = (size_t)(end - p) + strlen(both);
			return fx->ts[k];
		}
		if (!strncmp(end, ".blk16_0", 8) && !ident_char(end[8])) {
			*len = (size_t)(end - p) + 8;
			return fx->ts[k];
		}
		return NULL;
	}
	k = var_index(text, p, "l", &end);
	const char *v = k >= 0 ? pair_value(fx, k) : NULL;
	if (!v) {
		return NULL;
	}
	if (!strncmp(end, ".blk16_0", 8) && !ident_char(end[8])) {
		*len = (size_t)(end - p) + 8;
		return v;
	}
	char second[32];
	int n = snprintf(second, sizeof(second), ", l%ld", k + 1);
	if (strncmp(end, second, (size_t)n) || ident_char(end[n])) {
		return NULL;
	}
	const char *after = end + n;
	if (p > text && p[-1] == '{') { // {lK, lK+1}: a value unless a field of it is read
		if (*after != '}' || after[1] == '.' || after[1] == '}' || (p - 1 > text && p[-2] == '{')) {
			return NULL;
		}
		*len = (size_t)(after + 1 - p);
		*back = 1;
		return p - 1 == text ? NULL : v; // at the start it is a tuple target
	}
	int arg_start = p - text >= 2 && (p[-1] == '(' || (p[-1] == ' ' && p[-2] == ','));
	if (!arg_start || (*after != ',' && *after != ')') || in_braces(text, p)) {
		return NULL;
	}
	*len = (size_t)(after - p);
	return v;
}

// The part of a statement that is read: all of it, or what follows the target of an assignment.
static size_t read_start(const char *s) {
	const char *eq = strstr(s, " = ");
	if (!eq) {
		return 0;
	}
	for (const char *p = s; p < eq; p++) {
		if (*p == '(' || *p == '[' || *p == '?') {
			return 0; // the " = " is inside an expression, or the target computes something
		}
	}
	return (size_t)(eq + 3 - s);
}

static const char *replace_reads(Lifter *L, Facts *fx, const char *text, size_t from) {
	if (!text) {
		return text;
	}
	for (size_t at = from; text[at]; at++) {
		if (text[at] != 'l' && text[at] != 't') {
			continue;
		}
		size_t len, back;
		const char *v = read_at(fx, text, text + at, &len, &back);
		if (!v) {
			continue;
		}
		text = afmt(L, "%.*s%s%s", (int)(at - back), text, v, text + at + len);
		at = at - back + strlen(v) - 1;
		const char *e;
		long t = var_index(v, v, "t", &e);
		if (t >= 0 && t < fx->ntemps) {
			fx->tcount[t]++; // the read now names the temporary
		}
	}
	return text;
}

// ---- updating facts after a statement

// "tsN = {0, 0};" or "tsN.blk16_0 = {Y};": the N, else -1.
static long ts_setup(const char *s) {
	const char *end;
	long n = var_index(s, s, "ts", &end);
	if (n < 0) {
		return -1;
	}
	int packed = !strncmp(end, ".blk16_0 = {", 12) && !strcmp(s + strlen(s) - 2, "};") && !strstr(end + 12, "(");
	return !strcmp(end, " = {0, 0};") || packed ? n : -1;
}


static void forget_slot(Facts *fx, long k) {
	if (k < 0 || k >= fx->nslots) {
		return;
	}
	fx->zero[k] = 0;
	fx->pair[k] = NULL;
	if (k > 0) {
		fx->pair[k - 1] = NULL;
	}
}

// The statement may change slot k: it writes it, stores a field of it or of the slot before, or
// passes a local's address to a call.
static int changes_slot(const char *s, long k, int escapes) {
	char name[32];
	int n = snprintf(name, sizeof(name), "l%ld", k);
	if (escapes || tidy_writes_name(s, name)) {
		return 1;
	}
	for (long j = k - 1; j <= k; j++) {
		n = snprintf(name, sizeof(name), "l%ld.", j);
		if (j >= 0 && !strncmp(s, name, (size_t)n)) {
			return 1;
		}
	}
	return 0;
}

// Forgets every fact the statement may invalidate (it may write the slots or the stored value).
static void forget_written(Facts *fx, const char *s) {
	int escapes = strstr(s, "&l") && tidy_has_call(s, strlen(s)) && !strstr(s, "memset(&l");
	int kept = 0;
	for (int i = 0; i < fx->nactive; i++) {
		long id = fx->active[i];
		if (id < 0) {
			long n = -1 - id;
			char name[32];
			int len = snprintf(name, sizeof(name), "ts%ld", n);
			const char *v = fx->ts[n];
			int setup = ts_setup(s) == n; // learn() handles "tsN = {0, 0}" and the pack
			int written = escapes || (!setup && !strncmp(s, name, (size_t)len) && !ident_char(s[len]) && read_start(s) > 0) ||
			              (v && *v && strcmp(v, NULL_HANDLE) && tidy_writes_name(s, v));
			if (written) {
				fx->ts[n] = NULL;
				continue;
			}
		} else {
			if (changes_slot(s, id, escapes)) { // slot facts: its zero, and pairs through it
				forget_slot(fx, id);
			}
			const char *v = fx->pair[id];
			if (v && ((strcmp(v, NULL_HANDLE) && tidy_writes_name(s, v)) || changes_slot(s, id + 1, 0))) {
				fx->pair[id] = NULL;
			}
			if (!fx->zero[id] && !fx->pair[id]) {
				continue;
			}
		}
		fx->active[kept++] = id;
	}
	fx->nactive = kept;
}

// Records what the statement stores: a pair, zeroed slots, a copied zero slot, a packed ts value.
static void learn(Lifter *L, Facts *fx, const char *s) {
	const char *end;
	char *e;
	long a = var_index(s, s + 1, "l", &end);
	if (s[0] == '{' && a >= 0 && a + 1 < fx->nslots && !strncmp(end, ", l", 3) &&
	    strtol(end + 3, &e, 10) == a + 1 && !strncmp(e, "} = ", 4)) {
		const char *v = afmt(L, "%.*s", (int)(strlen(e + 4) - 1), e + 4);
		if (stable_value(fx, v)) {
			fx->pair[a] = v;
			activate(fx, a);
		}
		return;
	}
	if (!strncmp(s, "memset(&l", 9)) {
		long k = strtol(s + 9, &e, 10);
		long bytes = !strncmp(e, ", 0, ", 5) ? strtol(e + 5, NULL, 0) : 0;
		for (long j = k; j < k + bytes / SLOT_BYTES && j < fx->nslots; j++) {
			forget_slot(fx, j); // also a pair that starts in or just before the zeroed range
			fx->zero[j] = 1;
			activate(fx, j);
		}
		return;
	}
	long m = var_index(s, s, "l", &end);
	if (m >= 0 && m < fx->nslots && !strncmp(end, " = l", 4)) {
		long k = strtol(end + 4, &e, 10);
		if (k >= 0 && k < fx->nslots && !strcmp(e, ";") && fx->zero[k]) {
			fx->zero[m] = 1;
			activate(fx, m);
		}
		return;
	}
	long n = var_index(s, s, "ts", &end);
	if (n < 0 || n >= fx->nts) {
		return;
	}
	if (!strcmp(end, " = {0, 0};")) {
		fx->ts[n] = "";
		activate(fx, -1 - n);
	} else if (ts_setup(s) == n) { // the pack: only right after the zeroing
		const char *v = afmt(L, "%.*s", (int)(strlen(end + 12) - 2), end + 12);
		fx->ts[n] = fx->ts[n] && !*fx->ts[n] && stable_value(fx, v) ? v : NULL;
	}
}

// ---- copies left in temporaries

// Facts holding the temporary now hold what it copied (successors inherit them).
static void rename_in_facts(Facts *fx, const char *name, const char *v) {
	for (int i = 0; i < fx->nactive; i++) {
		long id = fx->active[i];
		const char **slot = id < 0 ? &fx->ts[-1 - id] : &fx->pair[id];
		if (*slot && !strcmp(*slot, name)) {
			*slot = v;
		}
	}
}

static const char *replace_all(Lifter *L, const char *text, const char *name, const char *v) {
	while (text && tidy_count_in(text, name)) {
		text = tidy_replace_ident(L, text, name, v);
	}
	return text;
}

/* "tX = V;" with V stable: V replaces tX in the rest of the block when every mention of tX is there,
 * nothing writes tX again and nothing writes V before the last use. */
static int replace_copy(Lifter *L, Facts *fx, BlockOut *bo, int i) {
	const char *s = bo->stmts[i].text, *end;
	long x = var_index(s, s, "t", &end);
	if (x < 0 || x >= fx->ntemps || strncmp(end, " = ", 3) || s[strlen(s) - 1] != ';') {
		return 0;
	}
	const char *v = afmt(L, "%.*s", (int)(strlen(end + 3) - 1), end + 3);
	char name[32];
	snprintf(name, sizeof(name), "t%ld", x);
	if (!stable_value(fx, v)) {
		return 0;
	}
	int in_tail = tidy_count_in(bo->cond_taken, name) + tidy_count_in(bo->switch_expr, name);
	int found = in_tail, last = i;
	for (int j = i + 1; j < bo->nstmts; j++) {
		int c = bo->stmts[j].text ? tidy_count_in(bo->stmts[j].text, name) : 0;
		if (c && tidy_writes_name(bo->stmts[j].text, name)) {
			return 0;
		}
		found += c;
		last = c ? j : last;
	}
	if (found != fx->tcount[x] - 1) {
		return 0;
	}
	int end_stmt = in_tail ? bo->nstmts : last;
	for (int j = i + 1; j < end_stmt && strcmp(v, NULL_HANDLE); j++) {
		if (bo->stmts[j].text && tidy_writes_name(bo->stmts[j].text, v)) {
			return 0;
		}
	}
	for (int j = i + 1; j <= last; j++) {
		bo->stmts[j].text = replace_all(L, bo->stmts[j].text, name, v);
	}
	bo->cond_taken = replace_all(L, bo->cond_taken, name, v);
	bo->cond_fall = replace_all(L, bo->cond_fall, name, v);
	bo->switch_expr = replace_all(L, bo->switch_expr, name, v);
	long y = var_index(v, v, "t", &end);
	if (y >= 0 && y < fx->ntemps) {
		fx->tcount[y] += found - 1;
	}
	fx->tcount[x] = 0;
	bo->stmts[i].text = NULL;
	rename_in_facts(fx, name, v);
	return 1;
}

// ---- handle equality

// "E21_m4(a, b)" -> "(a == b)", "!E21_m4(a, b)" -> "(a != b)" when it has exactly two arguments.
static const char *equality(Lifter *L, const char *text) {
	if (!text) {
		return text;
	}
	for (const char *p = strstr(text, "E21_m4("); p; p = strstr(p + 1, "E21_m4(")) {
		if (p > text && ident_char(p[-1])) {
			continue;
		}
		const char *args = p + 7, *comma = NULL, *q = args;
		int depth = 0;
		for (; *q && (depth || *q != ')'); q++) {
			depth += (*q == '(' || *q == '{' || *q == '[') - (*q == ')' || *q == '}' || *q == ']');
			if (!depth && *q == ',') {
				if (comma) {
					break; // more than two arguments
				}
				comma = q;
			}
		}
		if (*q != ')' || !comma) {
			continue;
		}
		int neg = p > text && p[-1] == '!';
		const char *start = neg ? p - 1 : p;
		const char *lhs = afmt(L, "%.*s", (int)(comma - args), args);
		const char *rhs = afmt(L, "%.*s", (int)(q - comma - 2), comma + 2);
		if (!strcmp(lhs, NULL_HANDLE)) {
			const char *t = lhs;
			lhs = rhs;
			rhs = t;
		}
		size_t at = (size_t)(start - text);
		text = afmt(L, "%.*s(%s %s %s)%s", (int)at, text, lhs, neg ? "!=" : "==", rhs, q + 1);
		p = text + at;
	}
	return text;
}

// ---- driver

static void handle_block(Lifter *L, Facts *fx, BlockOut *bo) {
	for (int i = 0; i < bo->nstmts; i++) {
		const char *s = bo->stmts[i].text;
		if (!s) {
			continue;
		}
		s = replace_reads(L, fx, s, read_start(s));
		bo->stmts[i].text = s;
		forget_written(fx, s);
		learn(L, fx, s);
	}
	bo->cond_taken = replace_reads(L, fx, bo->cond_taken, 0);
	bo->cond_fall = replace_reads(L, fx, bo->cond_fall, 0);
	bo->switch_expr = replace_reads(L, fx, bo->switch_expr, 0);
	for (int i = 0; i < bo->nstmts; i++) {
		if (bo->stmts[i].text) {
			replace_copy(L, fx, bo, i);
		}
	}
	for (int i = 0; i < bo->nstmts; i++) {
		bo->stmts[i].text = equality(L, bo->stmts[i].text);
	}
	bo->cond_taken = equality(L, bo->cond_taken);
	bo->cond_fall = equality(L, bo->cond_fall);
	tidy_compact(bo);
}

static void count_ts_in(Facts *fx, const char *s) {
	for (const char *p = s ? strstr(s, "ts") : NULL; p; p = strstr(p + 1, "ts")) {
		const char *end;
		long k = var_index(s, p, "ts", &end);
		if (k >= 0 && k < fx->nts) {
			fx->tcount[k]++; // reused as the ts mention count once temporaries are done
		}
	}
}

// Drops the setup of ts values whose every other read was replaced (only setup lines mention them).
static void drop_unread_ts(Lifter *L, Facts *fx) {
	free(fx->tcount);
	fx->ntemps = fx->nts;
	fx->tcount = calloc((size_t)fx->nts + 1, sizeof(int));
	int *setups = calloc((size_t)fx->nts + 1, sizeof(int));
	each_text(L, fx, count_ts_in);
	for (int pass = 0; pass < 2; pass++) {
		for (int b = 0; b < L->f->nblocks; b++) {
			BlockOut *bo = &L->bo[b];
			for (int i = 0; i < bo->nstmts; i++) {
				long n = bo->stmts[i].text ? ts_setup(bo->stmts[i].text) : -1;
				if (n < 0 || n >= fx->nts) {
					continue;
				}
				if (pass == 0) {
					setups[n]++;
				} else if (setups[n] == fx->tcount[n]) {
					bo->stmts[i].text = NULL;
				}
			}
			if (pass == 1) {
				tidy_compact(bo);
			}
		}
	}
	free(setups);
}

// The facts holding at a point, to carry into a successor only its predecessor reaches.
typedef struct {
	int n;
	long *id;
	const char **value; // pair or ts value
	unsigned char *zero;
} Snapshot;

static Snapshot snapshot_take(const Facts *fx) {
	Snapshot sn = {fx->nactive, malloc(sizeof(long) * (size_t)(fx->nactive + 1)),
	               malloc(sizeof(char *) * (size_t)(fx->nactive + 1)), malloc((size_t)fx->nactive + 1)};
	for (int i = 0; i < fx->nactive; i++) {
		long id = fx->active[i];
		sn.id[i] = id;
		sn.value[i] = id < 0 ? fx->ts[-1 - id] : fx->pair[id];
		sn.zero[i] = id < 0 ? 0 : fx->zero[id];
	}
	return sn;
}

static void snapshot_restore(Facts *fx, const Snapshot *sn) {
	facts_reset(fx);
	for (int i = 0; i < sn->n; i++) {
		long id = sn->id[i];
		if (id < 0) {
			fx->ts[-1 - id] = sn->value[i];
		} else {
			fx->pair[id] = sn->value[i];
			fx->zero[id] = sn->zero[i];
		}
		activate(fx, id);
	}
}

static void snapshot_free(Snapshot *sn) {
	free(sn->id);
	free(sn->value);
	free(sn->zero);
}

static int sole_predecessor_is(const Lifter *L, int s, int b) {
	const Block *sb = &L->f->blocks[s];
	return s != b && sb->npred == 1 && sb->pred[0] == b && L->bo[s].lifted;
}

typedef struct {
	int block;
	Snapshot facts;
} Pending;

/* Handles block `root` and, depth first, every successor only its predecessor reaches, each starting
 * from the facts at the end of its predecessor (after the predecessor's condition). */
static void handle_tree(Lifter *L, Facts *fx, int root, unsigned char *done, Pending *stack) {
	int top = 0;
	stack[top++] = (Pending){root, {0, NULL, NULL, NULL}};
	while (top > 0) {
		Pending p = stack[--top];
		snapshot_restore(fx, &p.facts);
		snapshot_free(&p.facts);
		BlockOut *bo = &L->bo[p.block];
		done[p.block] = 1;
		handle_block(L, fx, bo);
		forget_written(fx, bo->cond_taken ? bo->cond_taken : "");
		forget_written(fx, bo->switch_expr ? bo->switch_expr : "");
		const Block *bl = &L->f->blocks[p.block];
		for (int k = 0; k < bl->nsucc; k++) {
			int s = bl->succ[k];
			if (!done[s] && sole_predecessor_is(L, s, p.block)) {
				done[s] = 1;
				stack[top++] = (Pending){s, snapshot_take(fx)};
			}
		}
	}
}

void tidy_handles(Lifter *L) {
	Facts fx;
	facts_init(L, &fx);
	int n = L->f->nblocks;
	unsigned char *done = calloc((size_t)n + 1, 1);
	Pending *stack = calloc((size_t)n + 1, sizeof(Pending));
	for (int b = 0; b < n; b++) {
		const Block *bl = &L->f->blocks[b];
		int inherits = bl->npred == 1 && sole_predecessor_is(L, b, bl->pred[0]) && L->bo[bl->pred[0]].lifted;
		if (!done[b] && L->bo[b].lifted && !inherits) {
			handle_tree(L, &fx, b, done, stack);
		}
	}
	for (int b = 0; b < n; b++) { // unreachable cycles of single-predecessor blocks
		if (!done[b] && L->bo[b].lifted) {
			handle_tree(L, &fx, b, done, stack);
		}
	}
	free(done);
	free(stack);
	drop_unread_ts(L, &fx);
	facts_free(&fx);
}

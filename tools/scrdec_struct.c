// scrdec: control-flow structuring (if/else, while/do-while, switch, break/continue, goto as the
// fallback) and printing of a lifted function body.
#include <stdlib.h>
#include <string.h>

#include "scrdec_lift.h"

enum { N_SEQ, N_BLOCK, N_IF, N_WHILE, N_DOWHILE, N_SWITCH, N_BREAK, N_CONTINUE, N_GOTO, N_TEXT };

typedef struct Node Node;
struct Node {
	int kind;
	int block;              // N_BLOCK, N_GOTO target
	const char *cond, *neg; // N_IF / loops; N_SWITCH: the switch expression
	uint32_t addr;
	Node *then, *els;       // N_IF; loops use `then` as the body
	Node **kids;            // N_SEQ items; N_SWITCH case bodies
	int nkids, cap;
	int **case_vals;        // N_SWITCH: values per case body (-1 = default)
	int *ncase_vals;
	Stmt *stmts;            // N_TEXT
	int nstmts;
};

typedef struct {
	Lifter *L;
	const Func *f;
	int n;
	int *rpo, *rpo_index, nrpo;
	int *idom, *ipdom;
	char **body;    // body[h][b]: b in the natural loop of header h (NULL if h is no header)
	int *loop_exit;
	char *emitted;
	char *labeled;
} Structurer;

typedef struct {
	int loop, exit, stop, in_switch;
} Ctx;

// ---- AST helpers

static Node *node(Structurer *S, int kind) {
	Node *n = arena_alloc(&S->L->arena, sizeof(Node));
	memset(n, 0, sizeof(*n));
	n->kind = kind;
	return n;
}

static void add(Structurer *S, Node *seq, Node *item) {
	if (seq->nkids == seq->cap) {
		int cap = seq->cap ? seq->cap * 2 : 4;
		Node **k = arena_alloc(&S->L->arena, sizeof(Node *) * (size_t)cap);
		if (seq->nkids) {
			memcpy(k, seq->kids, sizeof(Node *) * (size_t)seq->nkids);
		}
		seq->kids = k;
		seq->cap = cap;
	}
	seq->kids[seq->nkids++] = item;
}

static Node *goto_node(Structurer *S, int b) {
	Node *g = node(S, N_GOTO);
	g->block = b;
	S->labeled[b] = 1;
	return g;
}

// ---- graph analysis

static void dfs_order(Structurer *S, int b, char *seen, int *post, int *npost) {
	// iterative DFS producing post-order
	int *stack = malloc(sizeof(int) * (size_t)(S->n + 1) * 2);
	int sp = 0;
	stack[sp++] = b;
	stack[sp++] = 0;
	seen[b] = 1;
	while (sp > 0) {
		int k = stack[--sp], v = stack[--sp];
		const Block *bl = &S->f->blocks[v];
		if (k < bl->nsucc) {
			stack[sp++] = v;
			stack[sp++] = k + 1;
			int s = bl->succ[k];
			if (!seen[s]) {
				seen[s] = 1;
				stack[sp++] = s;
				stack[sp++] = 0;
			}
			continue;
		}
		post[(*npost)++] = v;
	}
	free(stack);
}

static int intersect(const int *dom, const int *order, int a, int b) {
	while (a != b) {
		while (order[a] > order[b]) {
			a = dom[a];
		}
		while (order[b] > order[a]) {
			b = dom[b];
		}
	}
	return a;
}

// Cooper-Harvey-Kennedy dominators over the reverse post-order.
static void dominators(Structurer *S) {
	for (int i = 0; i < S->n; i++) {
		S->idom[i] = -1;
	}
	S->idom[0] = 0;
	for (int changed = 1; changed;) {
		changed = 0;
		for (int k = 1; k < S->nrpo; k++) {
			int b = S->rpo[k], nd = -1;
			const Block *bl = &S->f->blocks[b];
			for (int j = 0; j < bl->npred; j++) {
				int p = bl->pred[j];
				if (S->idom[p] < 0) {
					continue;
				}
				nd = nd < 0 ? p : intersect(S->idom, S->rpo_index, p, nd);
			}
			if (nd >= 0 && S->idom[b] != nd) {
				S->idom[b] = nd;
				changed = 1;
			}
		}
	}
}

static int is_exit_block(const Block *b) { return b->term == T_RET || b->term == T_BAD || b->nsucc == 0; }

// Post-dominators: dominators of the reversed graph with a virtual exit node `n`.
static void post_dominators(Structurer *S) {
	int n = S->n;
	int *order = malloc(sizeof(int) * (size_t)(n + 1));
	int *pdom = malloc(sizeof(int) * (size_t)(n + 1));
	int *list = malloc(sizeof(int) * (size_t)(n + 1));
	char *seen = calloc((size_t)n + 1, 1);
	int nl = 0;
	// reverse-graph DFS from the virtual exit, iterative over predecessors
	int *stack = malloc(sizeof(int) * (size_t)(n + 2) * 2);
	int sp = 0;
	for (int b = 0; b < n; b++) {
		if (!is_exit_block(&S->f->blocks[b]) || seen[b]) {
			continue;
		}
		seen[b] = 1;
		stack[sp++] = b;
		stack[sp++] = 0;
		while (sp > 0) {
			int k = stack[--sp], v = stack[--sp];
			const Block *bl = &S->f->blocks[v];
			if (k < bl->npred) {
				stack[sp++] = v;
				stack[sp++] = k + 1;
				int p = bl->pred[k];
				if (!seen[p]) {
					seen[p] = 1;
					stack[sp++] = p;
					stack[sp++] = 0;
				}
				continue;
			}
			list[nl++] = v;
		}
	}
	// post-order list ends with the virtual exit; order = reverse post-order index
	list[nl++] = n;
	for (int i = 0; i <= n; i++) {
		order[i] = -1;
		pdom[i] = -1;
	}
	for (int i = 0; i < nl; i++) {
		order[list[i]] = nl - 1 - i;
	}
	pdom[n] = n;
	for (int changed = 1; changed;) {
		changed = 0;
		for (int i = nl - 2; i >= 0; i--) {
			int b = list[i], nd = -1;
			const Block *bl = &S->f->blocks[b];
			if (is_exit_block(bl)) {
				nd = n;
			}
			for (int k = 0; k < bl->nsucc; k++) {
				int s = bl->succ[k];
				if (pdom[s] < 0) {
					continue;
				}
				nd = nd < 0 ? s : intersect(pdom, order, s, nd);
			}
			if (nd >= 0 && pdom[b] != nd) {
				pdom[b] = nd;
				changed = 1;
			}
		}
	}
	for (int b = 0; b < n; b++) {
		S->ipdom[b] = pdom[b] == n ? -1 : pdom[b];
	}
	free(stack);
	free(seen);
	free(list);
	free(pdom);
	free(order);
}

static int dominates(const Structurer *S, int a, int b) {
	for (int guard = 0; b >= 0 && guard <= S->n; guard++) {
		if (a == b) {
			return 1;
		}
		if (S->idom[b] == b) {
			return 0;
		}
		b = S->idom[b];
	}
	return 0;
}

static void natural_loop(Structurer *S, int h, int tail) {
	char *body = S->body[h];
	int *stack = malloc(sizeof(int) * (size_t)(S->n + 1));
	int sp = 0;
	body[h] = 1;
	if (!body[tail]) {
		body[tail] = 1;
		stack[sp++] = tail;
	}
	while (sp > 0) {
		const Block *bl = &S->f->blocks[stack[--sp]];
		for (int j = 0; j < bl->npred; j++) {
			int p = bl->pred[j];
			if (!body[p] && S->rpo_index[p] >= 0) {
				body[p] = 1;
				stack[sp++] = p;
			}
		}
	}
	free(stack);
}

// Loop exit = the outside block most often targeted from the body (ties: earliest in RPO).
static int choose_exit(Structurer *S, int h) {
	int *count = calloc((size_t)S->n, sizeof(int));
	int best = -1;
	for (int b = 0; b < S->n; b++) {
		if (!S->body[h][b]) {
			continue;
		}
		const Block *bl = &S->f->blocks[b];
		for (int k = 0; k < bl->nsucc; k++) {
			int s = bl->succ[k];
			if (S->body[h][s]) {
				continue;
			}
			count[s]++;
			if (best < 0 || count[s] > count[best] ||
			    (count[s] == count[best] && S->rpo_index[s] < S->rpo_index[best])) {
				best = s;
			}
		}
	}
	free(count);
	return best;
}

static void find_loops(Structurer *S) {
	for (int k = 0; k < S->nrpo; k++) {
		int u = S->rpo[k];
		const Block *bl = &S->f->blocks[u];
		for (int j = 0; j < bl->nsucc; j++) {
			int h = bl->succ[j];
			if (!dominates(S, h, u)) {
				continue;
			}
			if (!S->body[h]) {
				S->body[h] = calloc((size_t)S->n, 1);
			}
			natural_loop(S, h, u);
		}
	}
	for (int h = 0; h < S->n; h++) {
		S->loop_exit[h] = S->body[h] ? choose_exit(S, h) : -1;
	}
}

// ---- building the AST

static void emit_seq(Structurer *S, Ctx c, int b, Node *seq, int entering_loop);

static int in_ctx_loop(const Structurer *S, const Ctx *c, int b) { return c->loop < 0 || S->body[c->loop][b]; }

// Edge handling shared by every jump: continue / break / goto, or 0 if the target can be inlined.
static int special_edge(Structurer *S, const Ctx *c, int t, Node *seq) {
	if (t == c->stop) {
		return 1;
	}
	if (c->loop >= 0 && t == c->loop) {
		add(S, seq, node(S, N_CONTINUE));
		return 1;
	}
	if (c->exit >= 0 && t == c->exit) {
		add(S, seq, c->in_switch ? goto_node(S, t) : node(S, N_BREAK));
		return 1;
	}
	if (S->emitted[t]) {
		add(S, seq, goto_node(S, t));
		return 1;
	}
	return 0;
}

// A branch target is inlined when it is only reachable from here.
static int may_inline(const Structurer *S, const Ctx *c, int from, int t) {
	const Block *bl = &S->f->blocks[t];
	if (!in_ctx_loop(S, c, t)) {
		for (int j = 0; j < bl->npred; j++) {
			if (!in_ctx_loop(S, c, bl->pred[j])) {
				return 0;
			}
		}
	}
	return bl->npred == 1 || S->idom[t] == from;
}

static Node *branch(Structurer *S, Ctx c, int from, int t) {
	Node *seq = node(S, N_SEQ);
	if (special_edge(S, &c, t, seq)) {
		return seq;
	}
	if (!may_inline(S, &c, from, t)) {
		add(S, seq, goto_node(S, t));
		return seq;
	}
	emit_seq(S, c, t, seq, 0);
	return seq;
}

static int follow_of(const Structurer *S, const Ctx *c, int b) {
	int f = S->ipdom[b];
	if (f >= 0 && !in_ctx_loop(S, c, f)) {
		return -1;
	}
	return f;
}

static Node *block_node(Structurer *S, int b) {
	Node *n = node(S, N_BLOCK);
	n->block = b;
	S->emitted[b] = 1;
	return n;
}

static void emit_if(Structurer *S, Ctx c, int b, Node *seq, int *next) {
	const Block *bl = &S->f->blocks[b];
	const BlockOut *o = &S->L->bo[b];
	int follow = follow_of(S, &c, b);
	Ctx inner = c;
	inner.stop = follow >= 0 ? follow : c.stop;
	Node *n = node(S, N_IF);
	n->cond = o->cond_fall ? o->cond_fall : "__cond";
	n->neg = o->cond_taken ? o->cond_taken : "!__cond";
	n->addr = o->term_addr;
	n->then = branch(S, inner, b, bl->succ[1]);
	n->els = branch(S, inner, b, bl->succ[0]);
	add(S, seq, n);
	*next = follow;
}

// Join of a switch without a post-dominator (e.g. the default returns): the block immediately
// dominated by the switch, not one of its case targets, entered by the most edges.
static int switch_join(const Structurer *S, const Ctx *c, int b) {
	const Block *bl = &S->f->blocks[b];
	int best = -1;
	for (int x = 0; x < S->n; x++) {
		if (S->idom[x] != b || x == b || !in_ctx_loop(S, c, x)) {
			continue;
		}
		int is_case = 0;
		for (int k = 0; k < bl->nsucc; k++) {
			is_case |= bl->succ[k] == x;
		}
		if (!is_case && (best < 0 || S->f->blocks[x].npred > S->f->blocks[best].npred)) {
			best = x;
		}
	}
	return best >= 0 && S->f->blocks[best].npred > 1 ? best : -1;
}

static void emit_switch(Structurer *S, Ctx c, int b, Node *seq, int *next) {
	const Block *bl = &S->f->blocks[b];
	int follow = follow_of(S, &c, b);
	if (follow < 0) {
		follow = switch_join(S, &c, b);
	}
	Ctx inner = c;
	inner.stop = follow >= 0 ? follow : c.stop;
	inner.in_switch = 1;
	Node *sw = node(S, N_SWITCH);
	sw->cond = S->L->bo[b].switch_expr ? S->L->bo[b].switch_expr : "__switch";
	sw->addr = S->L->bo[b].term_addr;
	int n = bl->nsucc;
	sw->case_vals = arena_alloc(&S->L->arena, sizeof(int *) * (size_t)n);
	sw->ncase_vals = arena_alloc(&S->L->arena, sizeof(int) * (size_t)n);
	int *target_of_case = arena_alloc(&S->L->arena, sizeof(int) * (size_t)n);
	for (int k = 0; k < n; k++) {
		int t = bl->succ[k], slot = -1;
		for (int j = 0; j < sw->nkids; j++) {
			slot = target_of_case[j] == t ? j : slot;
		}
		if (slot < 0) {
			slot = sw->nkids;
			target_of_case[slot] = t;
			sw->case_vals[slot] = arena_alloc(&S->L->arena, sizeof(int) * (size_t)n);
			sw->ncase_vals[slot] = 0;
			add(S, sw, NULL);
		}
		sw->case_vals[slot][sw->ncase_vals[slot]++] = k == n - 1 ? -1 : k;
	}
	for (int j = 0; j < sw->nkids; j++) {
		Node *body = branch(S, inner, b, target_of_case[j]);
		add(S, body, node(S, N_BREAK));
		sw->kids[j] = body;
	}
	add(S, seq, sw);
	*next = follow;
}

static void emit_loop(Structurer *S, Ctx c, int h, Node *seq, int *next) {
	Ctx inner = {h, S->loop_exit[h], -1, 0};
	Node *w = node(S, N_WHILE);
	w->cond = "true";
	w->then = node(S, N_SEQ);
	emit_seq(S, inner, h, w->then, 1);
	add(S, seq, w);
	*next = S->loop_exit[h];
	(void)c;
}

// Emits block b and what follows it in the current region.
static void emit_seq(Structurer *S, Ctx c, int b, Node *seq, int entering_loop) {
	while (b >= 0) {
		if (!entering_loop && special_edge(S, &c, b, seq)) {
			return;
		}
		if (!entering_loop && S->body[b]) {
			emit_loop(S, c, b, seq, &b);
			continue;
		}
		entering_loop = 0;
		add(S, seq, block_node(S, b));
		const Block *bl = &S->f->blocks[b];
		int next = -1;
		if (!S->L->bo[b].lifted && bl->term != T_RET) {
			for (int k = 0; k < bl->nsucc; k++) {
				Node *g = node(S, N_SEQ);
				if (!special_edge(S, &c, bl->succ[k], g)) {
					add(S, g, goto_node(S, bl->succ[k]));
				}
				add(S, seq, g);
			}
			return;
		}
		switch (bl->term) {
		case T_FALL: case T_JMP: next = bl->succ[0]; break;
		case T_COND: emit_if(S, c, b, seq, &next); break;
		case T_SWITCH: emit_switch(S, c, b, seq, &next); break;
		default: return;
		}
		if (next >= 0 && !S->emitted[next] && next != c.stop && next != c.loop && next != c.exit &&
		    !may_inline(S, &c, b, next) && !(bl->term == T_COND || bl->term == T_SWITCH)) {
			add(S, seq, goto_node(S, next));
			return;
		}
		b = next;
	}
}

// ---- simplification

static int is_kind(const Node *seq, int kind) { return seq && seq->nkids == 1 && seq->kids[0]->kind == kind; }

static int count_continues(const Node *n) {
	if (!n) {
		return 0;
	}
	if (n->kind == N_CONTINUE) {
		return 1;
	}
	if (n->kind == N_WHILE || n->kind == N_DOWHILE) {
		return 0;
	}
	int c = count_continues(n->then) + count_continues(n->els);
	for (int i = 0; i < n->nkids; i++) {
		c += count_continues(n->kids[i]);
	}
	return c;
}

static int empty_block(const Structurer *S, const Node *n) {
	return n->kind == N_BLOCK && S->L->bo[n->block].nstmts == 0 && !S->labeled[n->block];
}

static const Structurer *g_cur; // the structurer being simplified (for empty-block checks)

static int empty_seq(const Node *n) {
	if (!n) {
		return 1;
	}
	if (n->kind != N_SEQ) {
		return empty_block(g_cur, n);
	}
	for (int i = 0; i < n->nkids; i++) {
		if (!empty_seq(n->kids[i])) {
			return 0;
		}
	}
	return 1;
}

static void simplify(Structurer *S, Node *n);

// Index of the first node that is not an empty, unlabeled block.
static int first_real(const Structurer *S, const Node *body) {
	int k = 0;
	while (k < body->nkids && body->kids[k]->kind == N_BLOCK && S->L->bo[body->kids[k]->block].nstmts == 0 &&
	       !S->labeled[body->kids[k]->block]) {
		k++;
	}
	return k;
}

static void simplify_loop(Structurer *S, Node *w) {
	Node *body = w->then;
	if (body->nkids && body->kids[body->nkids - 1]->kind == N_CONTINUE) {
		body->nkids--;
	}
	// while (true) { if (c) break; [else] X; ... }  ->  while (!c) { X; ... }
	int k = first_real(S, body);
	if (k < body->nkids && body->kids[k]->kind == N_IF) {
		Node *i = body->kids[k];
		int brk_then = is_kind(i->then, N_BREAK);
		int brk_else = is_kind(i->els, N_BREAK);
		if (brk_then || brk_else) {
			Node *rest = brk_then ? i->els : i->then;
			w->cond = brk_then ? i->neg : i->cond;
			w->addr = i->addr;
			Node *nb = node(S, N_SEQ);
			for (int j = 0; j < k; j++) {
				add(S, nb, body->kids[j]);
			}
			for (int j = 0; rest && j < (rest->kind == N_SEQ ? rest->nkids : 1); j++) {
				add(S, nb, rest->kind == N_SEQ ? rest->kids[j] : rest);
			}
			for (int j = k + 1; j < body->nkids; j++) {
				add(S, nb, body->kids[j]);
			}
			if (nb->nkids && nb->kids[nb->nkids - 1]->kind == N_CONTINUE) {
				nb->nkids--;
			}
			w->then = nb;
			return;
		}
	}
	// while (true) { ...; if (c) break; [else continue;] }  ->  do { ... } while (!c);
	if (!body->nkids || body->kids[body->nkids - 1]->kind != N_IF) {
		return;
	}
	Node *i = body->kids[body->nkids - 1];
	int brk_then = is_kind(i->then, N_BREAK) && (empty_seq(i->els) || is_kind(i->els, N_CONTINUE));
	int brk_else = is_kind(i->els, N_BREAK) && (empty_seq(i->then) || is_kind(i->then, N_CONTINUE));
	if (!(brk_then || brk_else)) {
		return;
	}
	body->nkids--;
	if (count_continues(body) != 0) {
		body->nkids++;
		return;
	}
	w->kind = N_DOWHILE;
	w->cond = brk_then ? i->neg : i->cond;
	w->addr = i->addr;
}

// "phX = e;" statements: returns the length of "phX" or 0.
static size_t phi_lhs(const char *t) {
	if (strncmp(t, "ph", 2)) {
		return 0;
	}
	const char *eq = strstr(t, " = ");
	return eq ? (size_t)(eq - t) : 0;
}

// Block of a branch that holds only phi assignments, or -1.
static int phi_only_block(Structurer *S, const Node *seq) {
	if (!seq || seq->kind != N_SEQ || seq->nkids != 1 || seq->kids[0]->kind != N_BLOCK) {
		return -1;
	}
	int b = seq->kids[0]->block;
	const BlockOut *o = &S->L->bo[b];
	if (S->labeled[b] || !o->lifted || o->nstmts == 0) {
		return -1;
	}
	for (int i = 0; i < o->nstmts; i++) {
		if (!phi_lhs(o->stmts[i].text)) {
			return -1;
		}
	}
	return b;
}

// if (c) { ph = a; } else { ph = b; }  ->  ph = c ? a : b;
static int fold_ternary(Structurer *S, Node *n) {
	int x = phi_only_block(S, n->then), y = phi_only_block(S, n->els);
	if (x < 0 || y < 0) {
		return 0;
	}
	const BlockOut *a = &S->L->bo[x], *b = &S->L->bo[y];
	if (a->nstmts != b->nstmts) {
		return 0;
	}
	for (int i = 0; i < a->nstmts; i++) {
		size_t la = phi_lhs(a->stmts[i].text), lb = phi_lhs(b->stmts[i].text);
		if (la != lb || strncmp(a->stmts[i].text, b->stmts[i].text, la)) {
			return 0;
		}
	}
	n->kind = N_TEXT;
	n->nstmts = a->nstmts;
	n->stmts = arena_alloc(&S->L->arena, sizeof(Stmt) * (size_t)a->nstmts);
	int swap = n->cond[0] == '!' && n->neg[0] != '!';
	if (swap) {
		const BlockOut *t = a;
		a = b;
		b = t;
	}
	for (int i = 0; i < a->nstmts; i++) {
		size_t l = phi_lhs(a->stmts[i].text);
		const char *va = a->stmts[i].text + l + 3, *vb = b->stmts[i].text + l + 3;
		n->stmts[i].addr = n->addr;
		const char *c = swap ? n->neg : n->cond, *nc = swap ? n->cond : n->neg;
		if (!strcmp(va, "1;") && !strcmp(vb, "0;")) {
			n->stmts[i].text = afmt(S->L, "%.*s = %s;", (int)l, a->stmts[i].text, c);
		} else if (!strcmp(va, "0;") && !strcmp(vb, "1;")) {
			n->stmts[i].text = afmt(S->L, "%.*s = %s;", (int)l, a->stmts[i].text, nc);
		} else {
			n->stmts[i].text = afmt(S->L, "%.*s = %s ? %.*s : %.*s;", (int)l, a->stmts[i].text, c,
			                        (int)strlen(va) - 1, va, (int)strlen(vb) - 1, vb);
		}
	}
	return 1;
}

static void simplify(Structurer *S, Node *n) {
	if (!n) {
		return;
	}
	for (int i = 0; i < n->nkids; i++) {
		simplify(S, n->kids[i]);
	}
	simplify(S, n->then);
	simplify(S, n->els);
	if (n->kind == N_WHILE && !strcmp(n->cond, "true")) {
		simplify_loop(S, n);
	}
	if (n->kind == N_IF && fold_ternary(S, n)) {
		return;
	}
	if (n->kind == N_IF && empty_seq(n->then) && !empty_seq(n->els)) {
		Node *t = n->then;
		const char *c = n->cond;
		n->then = n->els;
		n->els = t;
		n->cond = n->neg;
		n->neg = c;
	}
}

// ---- printing

static void indent(FILE *out, int depth) {
	for (int i = 0; i < depth; i++) {
		fputs("    ", out);
	}
}

static void print_node(Structurer *S, const Node *n, FILE *out, int depth);

static void print_seq_body(Structurer *S, const Node *n, FILE *out, int depth) {
	if (!n) {
		return;
	}
	if (n->kind != N_SEQ) {
		print_node(S, n, out, depth);
		return;
	}
	for (int i = 0; i < n->nkids; i++) {
		print_node(S, n->kids[i], out, depth);
	}
}

static uint32_t block_addr(const Structurer *S, int b) { return S->f->ins[S->f->blocks[b].first].pos; }

static void print_block(Structurer *S, int b, FILE *out, int depth) {
	const BlockOut *o = &S->L->bo[b];
	if (S->labeled[b]) {
		indent(out, depth > 0 ? depth - 1 : 0);
		fprintf(out, "L_%05x:%s\n", block_addr(S, b), o->nstmts ? "" : " ;");
	}
	for (int i = 0; i < o->nstmts; i++) {
		indent(out, depth);
		fprintf(out, "%s  // @%05x\n", o->stmts[i].text, o->stmts[i].addr);
	}
}

static int ends_flow(Structurer *S, const Node *n) {
	while (n && n->kind == N_SEQ && n->nkids) {
		n = n->kids[n->nkids - 1];
	}
	if (!n) {
		return 0;
	}
	if (n->kind == N_GOTO || n->kind == N_CONTINUE || n->kind == N_BREAK) {
		return 1;
	}
	return n->kind == N_BLOCK && S->f->blocks[n->block].term == T_RET && S->L->bo[n->block].lifted;
}

// Length of c to print inside "if (...)", skipping one pair of parentheses around the whole of it.
// The caller has already simplified it as a truth test (tidy_bit_test).
static int bare_cond(const char **c) {
	int len = (int)strlen(*c);
	if (len < 2 || (*c)[0] != '(' || (*c)[len - 1] != ')') {
		return len;
	}
	int depth = 0, quoted = 0;
	for (int k = 0; k + 1 < len; k++) {
		char ch = (*c)[k];
		if (quoted && ch == '\\') {
			k++;
			continue;
		}
		if (ch == '"') {
			quoted = !quoted;
		}
		if (quoted) {
			continue;
		}
		depth += (ch == '(') - (ch == ')');
		if (depth == 0) {
			return len; // the first group closes before the end
		}
	}
	(*c)++;
	return len - 2;
}

static void print_if(Structurer *S, const Node *n, FILE *out, int depth, int is_else_if) {
	if (!is_else_if) {
		indent(out, depth);
	}
	const char *cond = tidy_bit_test(S->L, n->cond, 1);
	int len = bare_cond(&cond);
	fprintf(out, "if (%.*s) {  // @%05x\n", len, cond, n->addr);
	print_seq_body(S, n->then, out, depth + 1);
	indent(out, depth);
	if (empty_seq(n->els)) {
		fputs("}\n", out);
		return;
	}
	const Node *e = n->els;
	if (e->kind == N_SEQ && e->nkids == 1 && e->kids[0]->kind == N_IF) {
		fputs("} else ", out);
		print_if(S, e->kids[0], out, depth, 1);
		return;
	}
	fputs("} else {\n", out);
	print_seq_body(S, e, out, depth + 1);
	indent(out, depth);
	fputs("}\n", out);
}

static void print_switch(Structurer *S, const Node *n, FILE *out, int depth) {
	indent(out, depth);
	fprintf(out, "switch (%s) {  // @%05x\n", n->cond, n->addr);
	for (int j = 0; j < n->nkids; j++) {
		for (int k = 0; k < n->ncase_vals[j]; k++) {
			indent(out, depth);
			if (n->case_vals[j][k] < 0) {
				fputs("default:\n", out);
			} else {
				fprintf(out, "case %d:\n", n->case_vals[j][k]);
			}
		}
		const Node *body = n->kids[j];
		for (int i = 0; i < body->nkids; i++) {
			int last_break = i == body->nkids - 1 && body->kids[i]->kind == N_BREAK;
			if (last_break && i > 0 && ends_flow(S, body->kids[i - 1])) {
				continue;
			}
			print_node(S, body->kids[i], out, depth + 1);
		}
	}
	indent(out, depth);
	fputs("}\n", out);
}

static void print_node(Structurer *S, const Node *n, FILE *out, int depth) {
	switch (n->kind) {
	case N_SEQ: print_seq_body(S, n, out, depth); return;
	case N_BLOCK: print_block(S, n->block, out, depth); return;
	case N_TEXT:
		for (int i = 0; i < n->nstmts; i++) {
			indent(out, depth);
			fprintf(out, "%s  // @%05x\n", n->stmts[i].text, n->stmts[i].addr);
		}
		return;
	case N_IF: print_if(S, n, out, depth, 0); return;
	case N_SWITCH: print_switch(S, n, out, depth); return;
	case N_BREAK: indent(out, depth); fputs("break;\n", out); return;
	case N_CONTINUE: indent(out, depth); fputs("continue;\n", out); return;
	case N_GOTO: indent(out, depth); fprintf(out, "goto L_%05x;\n", block_addr(S, n->block)); return;
	case N_WHILE:
		indent(out, depth);
		if (strcmp(n->cond, "true")) {
			const char *cond = tidy_bit_test(S->L, n->cond, 1);
			int len = bare_cond(&cond);
			fprintf(out, "while (%.*s) {  // @%05x\n", len, cond, n->addr);
		} else {
			fputs("while (true) {\n", out);
		}
		print_seq_body(S, n->then, out, depth + 1);
		indent(out, depth);
		fputs("}\n", out);
		return;
	case N_DOWHILE: {
		indent(out, depth);
		fputs("do {\n", out);
		print_seq_body(S, n->then, out, depth + 1);
		indent(out, depth);
		const char *cond = tidy_bit_test(S->L, n->cond, 1);
		int len = bare_cond(&cond);
		fprintf(out, "} while (%.*s);  // @%05x\n", len, cond, n->addr);
		return;
	}
	}
}

static long count_gotos(const Node *n) {
	if (!n) {
		return 0;
	}
	long c = n->kind == N_GOTO;
	for (int i = 0; i < n->nkids; i++) {
		c += count_gotos(n->kids[i]);
	}
	return c + count_gotos(n->then) + count_gotos(n->els);
}

// ---- short-circuit conditions: A branches to B (an empty condition block reached only from A);
// one of B's targets is A's other target X. Then A goes to X on (!a || b) and to Y on (a && !b),
// where a = A's condition for reaching B, b = B's condition for reaching X.

// Whether `s` occurs in the code of `c`, outside /* */ comments.
static int code_has(const char *c, const char *s) {
	size_t n = strlen(s);
	while (*c) {
		if (c[0] == '/' && c[1] == '*') {
			const char *end = strstr(c + 2, "*/");
			if (!end) {
				return 0;
			}
			c = end + 2;
			continue;
		}
		if (!strncmp(c, s, n)) {
			return 1;
		}
		c++;
	}
	return 0;
}

static const char *paren(Lifter *L, const char *c, const char *weak) {
	return code_has(c, weak) || code_has(c, "?") ? afmt(L, "(%s)", c) : c;
}

// An operand of || or &&: a truth test, parenthesised if it holds a weaker operator.
static const char *operand(Lifter *L, const char *c, const char *weak) {
	return paren(L, tidy_bit_test(L, c, 1), weak);
}

static int replace_succ(Block *bl, int from, int to) {
	int n = 0;
	for (int k = 0; k < bl->nsucc; k++) {
		if (bl->succ[k] == from) {
			bl->succ[k] = to;
			n++;
		}
	}
	return n;
}

static void drop_pred(Block *bl, int p) {
	int j = 0;
	for (int k = 0; k < bl->npred; k++) {
		if (bl->pred[k] != p) {
			bl->pred[j++] = bl->pred[k];
		}
	}
	bl->npred = j;
}

static void add_pred(Block *bl, int p) {
	for (int k = 0; k < bl->npred; k++) {
		if (bl->pred[k] == p) {
			return;
		}
	}
	bl->pred[bl->npred++] = p; // room: a merged B frees one slot in every target it had
}

static int mergeable(Lifter *L, int a, int b) {
	const Block *bb = &L->f->blocks[b];
	const BlockOut *o = &L->bo[b];
	return b != a && bb->term == T_COND && bb->npred == 1 && bb->pred[0] == a && o->lifted && !o->merged &&
	       o->nstmts == 0 && o->cond_taken && bb->succ[0] != bb->succ[1];
}

static int merge_once(Lifter *L, int a) {
	Block *ba = &L->f->blocks[a];
	BlockOut *oa = &L->bo[a];
	if (ba->term != T_COND || !oa->lifted || !oa->cond_taken || ba->succ[0] == ba->succ[1]) {
		return 0;
	}
	for (int side = 0; side < 2; side++) {
		int b = ba->succ[side], x = ba->succ[1 - side];
		if (!mergeable(L, a, b)) {
			continue;
		}
		Block *bb = &L->f->blocks[b];
		BlockOut *ob = &L->bo[b];
		int bx = bb->succ[0] == x ? 0 : bb->succ[1] == x ? 1 : -1;
		if (bx < 0) {
			continue;
		}
		int y = bb->succ[1 - bx];
		const char *ca = side == 0 ? oa->cond_taken : oa->cond_fall;  // A reaches B
		const char *na = side == 0 ? oa->cond_fall : oa->cond_taken;
		const char *cb = bx == 0 ? ob->cond_taken : ob->cond_fall;    // B reaches X
		const char *nb = bx == 0 ? ob->cond_fall : ob->cond_taken;
		const char *to_x = afmt(L, "%s || %s", operand(L, na, "?"), operand(L, cb, "?"));
		const char *to_y = afmt(L, "%s && %s", operand(L, ca, "||"), operand(L, nb, "||"));
		ba->succ[0] = y;
		ba->succ[1] = x;
		oa->cond_taken = to_y;
		oa->cond_fall = to_x;
		drop_pred(&L->f->blocks[x], b);
		drop_pred(&L->f->blocks[y], b);
		add_pred(&L->f->blocks[y], a);
		add_pred(&L->f->blocks[x], a);
		replace_succ(bb, x, b);
		replace_succ(bb, y, b);
		bb->npred = 0;
		ob->merged = 1;
		return 1;
	}
	return 0;
}

static void merge_conditions(Lifter *L) {
	for (int changed = 1, guard = 0; changed && guard < 64; guard++) {
		changed = 0;
		for (int a = 0; a < L->f->nblocks; a++) {
			while (merge_once(L, a)) {
				changed = 1;
			}
		}
	}
}

static void setup(Structurer *S, Lifter *L) {
	memset(S, 0, sizeof(*S));
	S->L = L;
	S->f = L->f;
	S->n = L->f->nblocks;
	int n = S->n;
	S->rpo = malloc(sizeof(int) * (size_t)n);
	S->rpo_index = malloc(sizeof(int) * (size_t)n);
	S->idom = malloc(sizeof(int) * (size_t)n);
	S->ipdom = malloc(sizeof(int) * (size_t)n);
	S->body = calloc((size_t)n, sizeof(char *));
	S->loop_exit = malloc(sizeof(int) * (size_t)n);
	S->emitted = calloc((size_t)n, 1);
	S->labeled = calloc((size_t)n, 1);
	char *seen = calloc((size_t)n, 1);
	int *post = malloc(sizeof(int) * (size_t)n);
	int npost = 0;
	dfs_order(S, 0, seen, post, &npost);
	for (int i = 0; i < n; i++) {
		S->rpo_index[i] = -1;
	}
	for (int i = 0; i < npost; i++) {
		S->rpo[i] = post[npost - 1 - i];
		S->rpo_index[S->rpo[i]] = i;
	}
	S->nrpo = npost;
	free(post);
	free(seen);
}

static void teardown(Structurer *S) {
	for (int i = 0; i < S->n; i++) {
		free(S->body[i]);
	}
	free(S->body);
	free(S->rpo);
	free(S->rpo_index);
	free(S->idom);
	free(S->ipdom);
	free(S->loop_exit);
	free(S->emitted);
	free(S->labeled);
}

// Structures and prints the function body; returns the number of gotos.
long struct_print(Lifter *L, FILE *out) {
	Structurer S;
	merge_conditions(L);
	setup(&S, L);
	dominators(&S);
	post_dominators(&S);
	find_loops(&S);
	Node *root = node(&S, N_SEQ);
	Ctx top = {-1, -1, -1, 0};
	emit_seq(&S, top, 0, root, 0);
	for (int k = 0; k < S.nrpo; k++) {
		int b = S.rpo[k];
		if (!S.emitted[b]) {
			S.labeled[b] = 1;
			emit_seq(&S, top, b, root, 0);
		}
	}
	for (int b = 0; b < S.n; b++) {
		if (!S.emitted[b] && !L->bo[b].merged) {
			S.labeled[b] = 1; // unreachable from the entry
			emit_seq(&S, top, b, root, 0);
		}
	}
	g_cur = &S;
	simplify(&S, root);
	print_seq_body(&S, root, out, 1);
	long gotos = count_gotos(root);
	teardown(&S);
	return gotos;
}

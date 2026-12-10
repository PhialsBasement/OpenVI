// Decode the exe's XOR-obfuscated strings at their decode loops: plain[i] = enc[i] ^ ((i + C) & 0xFF).
// Finds every short decode loop in .text, e.g.
//   lea edx, [rax + K]; xor dl, byte [B + rax + D]; mov byte [..], dl; inc rax; [cmp rax, N;] jne
// then replays the function linearly up to the loop (register constants, rsp offsets, stores of
// immediates and .rdata copies) to learn the counter start, the source bytes and the length.
//
// usage: exe_strings <game.exe>   (TSV on stdout, failed sites and counts on stderr)
#include "x64scan.h"

#define VEC_BYTES 32          // widest register tracked (ymm)
#define GPR_COUNT 16
#define VEC_COUNT 32
#define SLOT_COUNT (GPR_COUNT + VEC_COUNT)
#define GPR_BYTES 8
#define MAX_LOOP_BYTES 40     // decode loop body plus its back jump
#define MIN_LOOP_BYTES 6
#define LOOP_INSNS 6          // key, xor, store, inc, cmp, jne
#define MAX_STRING_LEN 4096
#define MAX_SHADOW 65536      // tracked stored bytes per function
#define MAX_SITES 4096        // decode loops per function
#define JNE_SHORT 0x75
#define FIRST_SAVED_XMM 6     // xmm6-xmm15 survive calls (Win64 ABI)
#define LAST_SAVED_XMM 15

// One tracked byte. origin: file VA it was read from, 0 when it came from an immediate.
struct cell {
	uint64_t origin;
	uint8_t value, known;
};

struct slot {
	struct cell c[VEC_BYTES];
	int stack;  // value is an offset from the function's entry rsp
};

struct address {
	int ok, stack;
	int64_t va;
};

struct stored {
	int stack;
	int64_t va;
	struct cell c;
};

struct state {
	struct slot r[SLOT_COUNT];
	struct stored *mem;
	size_t nmem;
	int64_t body_rsp, body_rbp;  // entry-rsp offsets of the function body's frame
	int have_rbp;
};

enum { RBP = 6, RSP = 7 };  // GPR family slots

// One decode loop: key = counter + key_add, encoded byte at src (one of its registers is the counter).
struct site {
	uint64_t func, start, end;
	int counter;
	int64_t key_add;
	x86_op_mem src;
	int has_limit;
	int64_t limit;
	int done;
};

struct stats {
	long sites, decoded, failed, unreached;
};

static struct image img;
static struct stats stats;

// ---- registers ------------------------------------------------------------------------------

static int is_high_byte(x86_reg r) {
	return r == X86_REG_AH || r == X86_REG_BH || r == X86_REG_CH || r == X86_REG_DH;
}

// Slot of a register: GPR family 0..15, vector register 16..47, or -1.
static int slot_of(x86_reg r) {
	if (r >= X86_REG_XMM0 && r <= X86_REG_XMM31) {
		return GPR_COUNT + (r - X86_REG_XMM0);
	}
	if (r >= X86_REG_YMM0 && r <= X86_REG_YMM31) {
		return GPR_COUNT + (r - X86_REG_YMM0);
	}
	if (r >= X86_REG_ZMM0 && r <= X86_REG_ZMM31) {
		return GPR_COUNT + (r - X86_REG_ZMM0);
	}
	return gpr(r);
}

static void forget_slot(struct state *st, int s) {
	if (s < 0) {
		return;
	}
	memset(&st->r[s], 0, sizeof st->r[s]);
}

static void set_value(struct state *st, int s, int64_t v, int stack) {
	forget_slot(st, s);
	for (int i = 0; i < GPR_BYTES; i++) {
		st->r[s].c[i] = (struct cell){0, (uint8_t)(v >> (8 * i)), 1};
	}
	st->r[s].stack = stack;
}

// 64-bit value of a GPR slot; 0 if any byte is unknown.
static int get_value(const struct state *st, int s, int64_t *v, int *stack) {
	if (s < 0 || s >= GPR_COUNT) {
		return 0;
	}
	uint64_t x = 0;
	for (int i = 0; i < GPR_BYTES; i++) {
		if (!st->r[s].c[i].known) {
			return 0;
		}
		x |= (uint64_t)st->r[s].c[i].value << (8 * i);
	}
	*v = (int64_t)x;
	*stack = st->r[s].stack;
	return 1;
}

static void forget_volatile(struct state *st) {
	static const int volatile_gprs[] = {0, 2, 3, 8, 9, 10, 11};  // rax rcx rdx r8-r11
	for (size_t i = 0; i < sizeof volatile_gprs / sizeof *volatile_gprs; i++) {
		forget_slot(st, volatile_gprs[i]);
	}
	for (int v = 0; v < VEC_COUNT; v++) {
		if (v < FIRST_SAVED_XMM || v > LAST_SAVED_XMM) {
			forget_slot(st, GPR_COUNT + v);
		}
	}
}

// ---- memory ---------------------------------------------------------------------------------

static struct address resolve(const struct state *st, const cs_insn *insn, const x86_op_mem *m) {
	struct address a = {0};
	if (m->segment != X86_REG_INVALID) {
		return a;
	}
	int64_t base = 0, index = 0;
	int base_stack = 0, index_stack = 0;
	if (m->base == X86_REG_RIP) {
		base = (int64_t)(insn->address + insn->size);
	} else if (m->base != X86_REG_INVALID && !get_value(st, gpr(m->base), &base, &base_stack)) {
		return a;
	}
	if (m->index != X86_REG_INVALID && !get_value(st, gpr(m->index), &index, &index_stack)) {
		return a;
	}
	if (index_stack) {
		return a;
	}
	a.ok = 1;
	a.stack = base_stack;
	a.va = base + index * m->scale + m->disp;
	return a;
}

// Known bytes stored anywhere in the program to globals with no file backing (static initializers
// fill these at runtime); filled by a collection pass over every function, then sorted by va.
struct global_store {
	int64_t va;
	size_t order;
	struct cell c;
};

static struct {
	struct global_store *v;
	size_t n, cap;
	int collecting;
} globals;

static void collect_global(int64_t va, struct cell c) {
	if (!c.known || va_ptr(&img, (uint64_t)va, 1)) {
		return;
	}
	if (globals.n == globals.cap) {
		size_t cap = globals.cap ? globals.cap * 2 : 1 << 20;
		struct global_store *v = realloc(globals.v, cap * sizeof *v);
		if (!v) {
			fprintf(stderr, "out of memory collecting global stores\n");
			exit(1);
		}
		globals.v = v;
		globals.cap = cap;
	}
	globals.v[globals.n] = (struct global_store){va, globals.n, c};
	globals.n++;
}

static int by_va_then_order(const void *a, const void *b) {
	const struct global_store *x = a, *y = b;
	if (x->va != y->va) {
		return x->va < y->va ? -1 : 1;
	}
	return x->order < y->order ? -1 : x->order > y->order;
}

// Sort and keep one entry per va; a va stored with different values anywhere becomes unknown.
static void finish_globals(void) {
	qsort(globals.v, globals.n, sizeof *globals.v, by_va_then_order);
	size_t n = 0;
	for (size_t i = 0; i < globals.n; i++) {
		struct global_store *g = &globals.v[i];
		if (n > 0 && globals.v[n - 1].va == g->va) {
			globals.v[n - 1].c.known &= globals.v[n - 1].c.value == g->c.value;
			continue;
		}
		globals.v[n++] = *g;
	}
	globals.n = n;
}

static struct cell global_byte(int64_t va) {
	size_t lo = 0, hi = globals.n;
	while (lo < hi) {
		size_t mid = (lo + hi) / 2;
		if (globals.v[mid].va < va) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	return lo < globals.n && globals.v[lo].va == va ? globals.v[lo].c : (struct cell){0};
}

static void store(struct state *st, struct address a, const struct cell *c, int n) {
	if (st->nmem + (size_t)n > MAX_SHADOW) {
		st->nmem = 0;
	}
	for (int i = 0; i < n; i++) {
		st->mem[st->nmem++] = (struct stored){a.stack, a.va + i, c[i]};
		if (globals.collecting && !a.stack) {
			collect_global(a.va + i, c[i]);
		}
	}
}

// Latest store in this function, else file bytes, else the program-wide global stores.
static struct cell load_byte(const struct state *st, int stack, int64_t va) {
	for (size_t i = st->nmem; i-- > 0;) {
		if (st->mem[i].stack == stack && st->mem[i].va == va) {
			return st->mem[i].c;
		}
	}
	if (stack) {
		return (struct cell){0};
	}
	const uint8_t *p = va_ptr(&img, (uint64_t)va, 1);
	return p ? (struct cell){(uint64_t)va, *p, 1} : global_byte(va);
}

static void load(const struct state *st, struct address a, struct cell *c, int n) {
	for (int i = 0; i < n; i++) {
		c[i] = a.ok ? load_byte(st, a.stack, a.va + i) : (struct cell){0};
	}
}

// ---- instruction effects --------------------------------------------------------------------

static int is_move(const char *m) {
	static const char *const moves[] = {"mov", "movabs", "movups", "movaps", "movdqu", "movdqa", "movq",
		"movd", "vmovups", "vmovaps", "vmovdqu", "vmovdqa", "vmovq", "vmovd", "vmovdqu8", "vmovdqu64"};
	for (size_t i = 0; i < sizeof moves / sizeof *moves; i++) {
		if (!strcmp(m, moves[i])) {
			return 1;
		}
	}
	return 0;
}

// Read operand op into c; returns the byte count, or 0 if it is unsupported.
static int read_operand(const struct state *st, const cs_insn *insn, const cs_x86_op *op, int width,
                        struct cell *c, int *stack) {
	*stack = 0;
	memset(c, 0, sizeof(struct cell) * VEC_BYTES);
	if (op->type == X86_OP_IMM) {
		for (int i = 0; i < width && i < GPR_BYTES; i++) {
			c[i] = (struct cell){0, (uint8_t)((uint64_t)op->imm >> (8 * i)), 1};
		}
		return width;
	}
	int n = op->size < width ? op->size : width;
	if (op->type == X86_OP_MEM) {
		load(st, resolve(st, insn, &op->mem), c, n);
		return n;
	}
	int s = slot_of(op->reg);
	if (s < 0 || is_high_byte(op->reg)) {
		return n;
	}
	memcpy(c, st->r[s].c, sizeof(struct cell) * (size_t)n);
	*stack = n == GPR_BYTES && st->r[s].stack;
	return n;
}

static void write_reg(struct state *st, x86_reg r, const struct cell *c, int n, int stack) {
	int s = slot_of(r);
	if (s < 0 || is_high_byte(r)) {
		forget_slot(st, s);
		return;
	}
	memcpy(st->r[s].c, c, sizeof(struct cell) * (size_t)n);
	st->r[s].stack = stack;
	if (s < GPR_COUNT && n == 4) {
		for (int i = 4; i < GPR_BYTES; i++) {
			st->r[s].c[i] = (struct cell){0, 0, 1};
		}
	}
}

static void zero_reg(struct state *st, x86_reg r) {
	struct cell zero[VEC_BYTES];
	for (int i = 0; i < VEC_BYTES; i++) {
		zero[i] = (struct cell){0, 0, 1};
	}
	write_reg(st, r, zero, VEC_BYTES, 0);
}

static void do_move(struct state *st, const cs_insn *insn) {
	const cs_x86_op *dst = &x86(insn)->operands[0], *src = &x86(insn)->operands[1];
	int width = dst->size > VEC_BYTES ? VEC_BYTES : dst->size;
	struct cell c[VEC_BYTES];
	int stack;
	int n = read_operand(st, insn, src, width, c, &stack);
	if (dst->type == X86_OP_REG) {
		write_reg(st, dst->reg, c, n, stack);
		return;
	}
	struct address a = resolve(st, insn, &dst->mem);
	if (a.ok) {
		store(st, a, c, n);
	}
}

static void do_lea(struct state *st, const cs_insn *insn) {
	const cs_x86_op *dst = &x86(insn)->operands[0];
	struct address a = resolve(st, insn, &x86(insn)->operands[1].mem);
	int s = gpr(dst->reg);
	if (!a.ok || dst->size != GPR_BYTES) {
		forget_slot(st, s);
		return;
	}
	set_value(st, s, a.va, a.stack);
}

// add/sub reg64, imm on a known register (keeps rsp offsets right).
static int do_add_imm(struct state *st, const cs_insn *insn) {
	const cs_x86_op *dst = &x86(insn)->operands[0], *src = &x86(insn)->operands[1];
	if (x86(insn)->op_count != 2 || dst->type != X86_OP_REG || src->type != X86_OP_IMM) {
		return 0;
	}
	int s = gpr(dst->reg), stack;
	int64_t v;
	if (dst->size != GPR_BYTES || !get_value(st, s, &v, &stack)) {
		return 0;
	}
	int64_t delta = !strcmp(insn->mnemonic, "add") ? src->imm : -src->imm;
	set_value(st, s, v + delta, stack);
	return 1;
}

static int is_zero_idiom(const cs_insn *insn) {
	const char *m = insn->mnemonic;
	if (strcmp(m, "xor") && strcmp(m, "pxor") && strcmp(m, "xorps") && strcmp(m, "vpxor") && strcmp(m, "vxorps")) {
		return 0;
	}
	const cs_x86 *x = x86(insn);
	for (int i = 0; i < x->op_count; i++) {
		if (x->operands[i].type != X86_OP_REG || x->operands[i].reg != x->operands[0].reg) {
			return 0;
		}
	}
	return 1;
}

static void do_push_pop(struct state *st, const cs_insn *insn) {
	int64_t v;
	int stack;
	if (!strcmp(insn->mnemonic, "pop") && x86(insn)->operands[0].type == X86_OP_REG) {
		forget_slot(st, slot_of(x86(insn)->operands[0].reg));
	}
	if (!get_value(st, RSP, &v, &stack)) {
		return;
	}
	set_value(st, RSP, v + (!strcmp(insn->mnemonic, "push") ? -GPR_BYTES : GPR_BYTES), stack);
}

// Any other instruction: written registers and its destination memory become unknown.
static void do_other(struct state *st, const cs_insn *insn) {
	cs_regs rd, wr;
	uint8_t nrd, nwr;
	if (cs_regs_access(cs, insn, rd, &nrd, wr, &nwr) == CS_ERR_OK) {
		for (int i = 0; i < nwr; i++) {
			forget_slot(st, slot_of(wr[i]));
		}
	}
	const cs_x86_op *dst = &x86(insn)->operands[0];
	if (x86(insn)->op_count == 0 || dst->type != X86_OP_MEM || !(dst->access & CS_AC_WRITE)) {
		return;
	}
	struct address a = resolve(st, insn, &dst->mem);
	struct cell unknown[VEC_BYTES] = {0};
	if (a.ok) {
		store(st, a, unknown, dst->size > VEC_BYTES ? VEC_BYTES : dst->size);
	}
}

static void step(struct state *st, const cs_insn *insn) {
	const char *m = insn->mnemonic;
	if (!strcmp(m, "call")) {
		forget_volatile(st);
	} else if (is_move(m) && x86(insn)->op_count == 2) {
		do_move(st, insn);
	} else if (!strcmp(m, "lea")) {
		do_lea(st, insn);
	} else if (is_zero_idiom(insn)) {
		zero_reg(st, x86(insn)->operands[0].reg);
	} else if (!strcmp(m, "push") || !strcmp(m, "pop")) {
		do_push_pop(st, insn);
	} else if ((strcmp(m, "add") && strcmp(m, "sub")) || !do_add_imm(st, insn)) {
		do_other(st, insn);
	}
}

// ---- decode loop matching -------------------------------------------------------------------

static int op_is(const cs_insn *insn, int i, x86_op_type type, int size) {
	const cs_x86_op *op = &x86(insn)->operands[i];
	return i < x86(insn)->op_count && op->type == type && op->size == size;
}

// Byte memory operand addressed as [reg + counter + disp] (either order, scale 1).
static int uses_counter(const x86_op_mem *m, int counter) {
	if (m->scale != 1 || m->segment != X86_REG_INVALID) {
		return 0;
	}
	return (gpr(m->base) == counter) != (gpr(m->index) == counter);
}

// lea KEY32, [counter + K]; xor KEY8, byte [src]
static int match_lea_xor(cs_insn **in, struct site *s, int *key) {
	if (strcmp(in[0]->mnemonic, "lea") || strcmp(in[1]->mnemonic, "xor")) {
		return 0;
	}
	const x86_op_mem *k = &x86(in[0])->operands[1].mem;
	if (!op_is(in[0], 0, X86_OP_REG, 4) || k->index != X86_REG_INVALID || gpr(k->base) < 0) {
		return 0;
	}
	*key = op_reg(in[0], 0);
	s->counter = gpr(k->base);
	s->key_add = k->disp;
	if (!op_is(in[1], 0, X86_OP_REG, 1) || op_reg(in[1], 0) != *key || !op_is(in[1], 1, X86_OP_MEM, 1)) {
		return 0;
	}
	s->src = x86(in[1])->operands[1].mem;
	return 1;
}

// mov T8, byte [src]; xor T8, counter8   (key = counter)
static int match_mov_xor(cs_insn **in, struct site *s, int *key) {
	if (strcmp(in[0]->mnemonic, "mov") || strcmp(in[1]->mnemonic, "xor")) {
		return 0;
	}
	if (!op_is(in[0], 0, X86_OP_REG, 1) || !op_is(in[0], 1, X86_OP_MEM, 1) || !op_is(in[1], 1, X86_OP_REG, 1)) {
		return 0;
	}
	if (op_reg(in[1], 0) != op_reg(in[0], 0) || is_high_byte(x86(in[1])->operands[1].reg)) {
		return 0;
	}
	*key = op_reg(in[0], 0);
	s->counter = op_reg(in[1], 1);
	s->key_add = 0;
	s->src = x86(in[0])->operands[1].mem;
	return 1;
}

// mov byte [..], KEY8; inc counter; [cmp counter, N;] jne start
static int match_tail(cs_insn **in, int n, struct site *s, int key) {
	if (n < 5 || strcmp(in[2]->mnemonic, "mov") || !op_is(in[2], 0, X86_OP_MEM, 1) || op_reg(in[2], 1) != key) {
		return 0;
	}
	if (strcmp(in[3]->mnemonic, "inc") || !op_is(in[3], 0, X86_OP_REG, GPR_BYTES) || op_reg(in[3], 0) != s->counter) {
		return 0;
	}
	if (n == 5) {
		return 1;
	}
	if (strcmp(in[4]->mnemonic, "cmp") || op_reg(in[4], 0) != s->counter || !op_is(in[4], 1, X86_OP_IMM, GPR_BYTES)) {
		return 0;
	}
	s->has_limit = 1;
	s->limit = x86(in[4])->operands[1].imm;
	return 1;
}

// Disassemble [start, jne_va] and match a decode loop.
static int match_site(uint64_t start, uint64_t jne_va, cs_insn **in, struct site *s) {
	int n = 0;
	for (uint64_t va = start; va <= jne_va; va += in[n++]->size) {
		if (n == LOOP_INSNS || !disasm(&img, va, in[n])) {
			return 0;
		}
	}
	if (in[n - 1]->address != jne_va || strcmp(in[n - 1]->mnemonic, "jne")) {
		return 0;
	}
	memset(s, 0, sizeof *s);
	int key;
	if (!match_lea_xor(in, s, &key) && !match_mov_xor(in, s, &key)) {
		return 0;
	}
	if (s->counter < 0 || !uses_counter(&s->src, s->counter) || key == s->counter) {
		return 0;
	}
	s->start = start;
	s->end = jne_va + 2;
	return match_tail(in, n, s, key);
}

static int find_sites(uint64_t fs, uint64_t fe, cs_insn **in, struct site *sites) {
	int n = 0;
	for (uint64_t va = fs; va + 2 <= fe && n < MAX_SITES; va++) {
		const uint8_t *p = va_ptr(&img, va, 2);
		if (!p || p[0] != JNE_SHORT) {
			continue;
		}
		int back = -(int8_t)p[1] - 2;
		if (back < MIN_LOOP_BYTES || back > MAX_LOOP_BYTES || va - (uint64_t)back < fs) {
			continue;
		}
		if (match_site(va - (uint64_t)back, va, in, &sites[n])) {
			sites[n++].func = fs;
		}
	}
	return n;
}

// ---- decoding and output --------------------------------------------------------------------

static void print_escaped(const uint8_t *p, int n) {
	while (n > 0 && p[n - 1] == 0) {
		n--;
	}
	for (int i = 0; i < n; i++) {
		if (p[i] >= 0x20 && p[i] < 0x7F && p[i] != '\\') {
			putchar(p[i]);
		} else {
			printf("\\x%02x", p[i]);
		}
	}
}

static void fail(const struct site *s, const char *why) {
	stats.failed++;
	fprintf(stderr, "fail\t0x%llx\t0x%llx\t%s\n", (unsigned long long)s->func, (unsigned long long)s->start, why);
}

// File VA of the string when its bytes are a straight copy of file data, else 0.
static uint64_t source_va(const struct cell *c, int n) {
	for (int i = 0; i < n; i++) {
		if (!c[0].origin || c[i].origin != c[0].origin + (uint64_t)i) {
			return 0;
		}
	}
	return c[0].origin;
}

static void decode_site(const struct state *st, const struct site *s, const cs_insn *first) {
	int64_t start;
	int stack;
	if (!get_value(st, s->counter, &start, &stack) || stack) {
		fail(s, "counter start unknown");
		return;
	}
	int64_t count = (s->has_limit ? s->limit : 0) - start;
	if (count < 1 || count > MAX_STRING_LEN) {
		fail(s, "bad length");
		return;
	}
	// first byte read: the counter's register replaced by its start value
	x86_op_mem m = s->src;
	if (gpr(m.base) == s->counter) {
		m.base = X86_REG_INVALID;
	} else {
		m.index = X86_REG_INVALID;
	}
	m.disp += start;
	struct address a = resolve(st, first, &m);
	if (!a.ok) {
		fail(s, "source base unknown");
		return;
	}
	static struct cell c[MAX_STRING_LEN];
	static uint8_t plain[MAX_STRING_LEN];
	load(st, a, c, (int)count);
	uint8_t key = (uint8_t)(start + s->key_add);
	for (int i = 0; i < count; i++) {
		if (!c[i].known) {
			fail(s, a.stack ? "stack bytes unknown" : "global bytes unknown");
			return;
		}
		plain[i] = c[i].value ^ (uint8_t)(i + key);
	}
	stats.decoded++;
	uint64_t src = source_va(c, (int)count);
	printf("0x%llx\t", (unsigned long long)s->func);
	src ? printf("0x%llx", (unsigned long long)src) : printf("code");
	printf("\t%lld\t%u\t", (long long)count, key);
	print_escaped(plain, (int)count);
	putchar('\n');
}

// Remember the function body's rsp (deepest) and rbp, the frame code after a ret or jmp runs in.
static void track_frame(struct state *st, const cs_insn *insn) {
	int64_t v;
	int stack;
	if (!strcmp(insn->mnemonic, "ret") || !strcmp(insn->mnemonic, "jmp")) {
		set_value(st, RSP, st->body_rsp, 1);
		if (st->have_rbp) {
			set_value(st, RBP, st->body_rbp, 1);
		}
		return;
	}
	if (get_value(st, RSP, &v, &stack) && stack && v < st->body_rsp) {
		st->body_rsp = v;
	}
	if (get_value(st, RBP, &v, &stack) && stack) {
		st->body_rbp = v;
		st->have_rbp = 1;
	}
}

static void reset_registers(struct state *st) {
	memset(st->r, 0, sizeof st->r);
	set_value(st, RSP, 0, 1);
	st->body_rsp = 0;
	st->have_rbp = 0;
}

// One linear pass over [fs, fe); with decode set, decodes each site when the pass reaches it.
static void run_pass(struct state *st, uint64_t fs, uint64_t fe, struct site *sites, int nsites, cs_insn *insn,
                     int decode) {
	reset_registers(st);
	int next = 0;
	for (uint64_t va = fs; va < fe && (!decode || next < nsites);) {
		if (!disasm(&img, va, insn)) {
			va++;
			continue;
		}
		while (next < nsites && sites[next].start < va) {
			next++;
		}
		if (decode && next < nsites && sites[next].start == va) {
			decode_site(st, &sites[next], insn);
			sites[next++].done = 1;
		}
		step(st, insn);
		track_frame(st, insn);
		va += insn->size;
	}
}

static void replay(struct state *st, uint64_t fs, uint64_t fe, struct site *sites, int nsites, cs_insn *insn) {
	st->nmem = 0;
	run_pass(st, fs, fe, sites, nsites, insn, 1);
	for (int i = 0; i < nsites; i++) {
		if (!sites[i].done) {
			stats.unreached++;
			fail(&sites[i], "not reached by linear replay");
		}
	}
}

// [start, end) of the f-th .pdata function.
static void function_at(size_t f, uint64_t *start, uint64_t *end) {
	*start = img.base + rd32(img.pdata + f * 12);
	*end = img.base + rd32(img.pdata + f * 12 + 4);
}

static void collect_all_globals(struct state *st, cs_insn *insn) {
	globals.collecting = 1;
	for (size_t f = 0; f < img.npdata; f++) {
		uint64_t fs, fe;
		function_at(f, &fs, &fe);
		st->nmem = 0;
		run_pass(st, fs, fe, NULL, 0, insn, 0);
	}
	globals.collecting = 0;
	finish_globals();
}

int main(int argc, char **argv) {
	if (argc != 2) {
		fprintf(stderr, "usage: %s <game.exe>\n", argv[0]);
		return 2;
	}
	if (load_image(argv[1], &img) != 0) {
		return 1;
	}
	if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) {
		fprintf(stderr, "capstone init failed\n");
		return 1;
	}
	cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
	cs_insn *in[LOOP_INSNS];
	for (int i = 0; i < LOOP_INSNS; i++) {
		in[i] = cs_malloc(cs);
	}
	static struct site sites[MAX_SITES];
	static struct state st;
	st.mem = malloc(sizeof *st.mem * MAX_SHADOW);
	if (!st.mem) {
		fprintf(stderr, "out of memory\n");
		return 1;
	}
	collect_all_globals(&st, in[0]);
	printf("decoder\tstring\tlength\tC\ttext\n");
	for (size_t f = 0; f < img.npdata; f++) {
		uint64_t fs, fe;
		function_at(f, &fs, &fe);
		int n = find_sites(fs, fe, in, sites);
		if (n == 0) {
			continue;
		}
		stats.sites += n;
		replay(&st, fs, fe, sites, n, in[0]);
	}
	fprintf(stderr, "sites %ld decoded %ld failed %ld (not reached %ld)\n", stats.sites, stats.decoded,
	        stats.failed, stats.unreached);
	return 0;
}

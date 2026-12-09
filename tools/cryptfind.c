// Locate the RPF9 cipher and name-hash functions in a game exe by code shape, not addresses.
//
//   block functions  functions that take the address of a 4096-byte static table made of 16
//                    byte-permutations (a key package's tables; the same signature find_keybank
//                    uses). Several cipher variants match, so all are written as candidates; the
//                    TOC (CBC) and file (CTR) roles are settled by decrypting real data in Python.
//   murmur_folded    contains both Murmur3-x64 constants and takes the address of a 256-byte table
//                    that is identity except A-Z -> a-z and '\' -> '/'.
//   murmur_raw       contains both constants, no fold table, same first call as murmur_folded,
//                    and shares a referrer (call, tail jump or lea) with it.
//   strlen           first direct call made by both name hashes.
//
// usage: cryptfind <exe> <out_crypt.cfg>
#include "x64scan.h"

#define PERMUTATION_TABLES 16
#define PERMUTATION_SIZE 256
#define TABLES_BYTES (PERMUTATION_TABLES * PERMUTATION_SIZE)
#define FOLD_TABLE_BYTES 256
#define MAX_FOUND 32

static const uint64_t MURMUR_C1 = 0x87C37B91114253D5ull;
static const uint64_t MURMUR_C2 = 0x4CF5AD432745937Full;

struct func_list {
	uint64_t start[MAX_FOUND];
	int n;
};

static void add_unique(struct func_list *l, uint64_t f) {
	if (!f) {
		return;
	}
	for (int i = 0; i < l->n; i++) {
		if (l->start[i] == f) {
			return;
		}
	}
	if (l->n < MAX_FOUND) {
		l->start[l->n++] = f;
	}
}

static int contains(const struct func_list *l, uint64_t f) {
	for (int i = 0; i < l->n; i++) {
		if (l->start[i] == f) {
			return 1;
		}
	}
	return 0;
}

static int is_permutation_tables(const uint8_t *p) {
	for (int t = 0; t < PERMUTATION_TABLES; t++) {
		uint8_t seen[PERMUTATION_SIZE] = {0};
		for (int i = 0; i < PERMUTATION_SIZE; i++) {
			uint8_t b = p[t * PERMUTATION_SIZE + i];
			if (seen[b]) {
				return 0;
			}
			seen[b] = 1;
		}
	}
	return 1;
}

static int is_fold_table(const uint8_t *p) {
	for (int i = 0; i < FOLD_TABLE_BYTES; i++) {
		int expect = (i >= 'A' && i <= 'Z') ? i + ('a' - 'A') : (i == '\\' ? '/' : i);
		if (p[i] != expect) {
			return 0;
		}
	}
	return 1;
}

typedef int (*table_predicate)(const uint8_t *);

static int table_matches(const struct image *img, uint64_t va, size_t need, table_predicate predicate) {
	const uint8_t *p = va_ptr(img, va, need);
	return p && predicate(p);
}

// Does the function address a matching table as [reg + image_base_reg + RVA]? MSVC uses this form
// in large images: "lea rB, [rip -> image base]" then "movzx r, byte [rI + rB + rva]".
static int uses_table_via_image_base(const struct image *img, uint64_t func, size_t need,
                                     table_predicate predicate) {
	uint64_t start, end;
	if (!func_bounds(img, func, &start, &end)) {
		return 0;
	}
	cs_insn *insn = cs_malloc(cs);
	int base_family = -1, found = 0;
	for (uint64_t pc = start; pc < end && !found && disasm(img, pc, insn); pc += insn->size) {
		const cs_x86 *x = x86(insn);
		const cs_x86_op *rip = rip_operand(insn);
		if (insn->id == X86_INS_LEA && rip && rip_target(insn, rip) == img->base && op_reg(insn, 0) >= 0) {
			base_family = op_reg(insn, 0);
			continue;
		}
		for (int i = 0; i < x->op_count && base_family >= 0; i++) {
			const cs_x86_op *op = &x->operands[i];
			if (op->type != X86_OP_MEM || op->mem.disp <= 0 ||
			    (gpr(op->mem.base) != base_family && gpr(op->mem.index) != base_family)) {
				continue;
			}
			found = table_matches(img, img->base + (uint64_t)op->mem.disp, need, predicate);
		}
	}
	cs_free(insn, 1);
	return found;
}

// Functions that take the address of a table satisfying the predicate, either with
// "lea reg, [rip+table]" or as image base + RVA.
static void find_table_users(const struct image *img, size_t need, table_predicate predicate,
                             struct func_list *out) {
	const uint8_t *t = img->data + img->text->raw;
	size_t n = img->text->rawsize;
	uint64_t text_va = img->base + img->text->va;
	uint64_t last_base_user = 0; // .text is scanned in address order, so one function's sites are adjacent
	cs_insn *insn = cs_malloc(cs);
	for (size_t i = 0; i + 7 <= n; i++) {
		if ((t[i] & 0xF8) != 0x48 || t[i + 1] != 0x8D || (t[i + 2] & 0xC7) != 0x05) {
			continue;
		}
		uint64_t va = text_va + i;
		uint64_t target = va + 7 + (int64_t)(int32_t)rd32(t + i + 3);
		int to_base = target == img->base;
		if (!to_base && !table_matches(img, target, need, predicate)) {
			continue;
		}
		if (!disasm(img, va, insn) || insn->id != X86_INS_LEA) {
			continue;
		}
		uint64_t f = func_start(img, va);
		if (!to_base) {
			add_unique(out, f);
			continue;
		}
		if (f != last_base_user && uses_table_via_image_base(img, f, need, predicate)) {
			add_unique(out, f);
		}
		last_base_user = f;
	}
	cs_free(insn, 1);
}

// Functions that reference target with call/jmp rel32 or "lea reg, [rip+target]" (dispatchers
// often tail-jump, and registrations store function pointers).
static void find_referrers(const struct image *img, uint64_t target, struct func_list *out) {
	const uint8_t *t = img->data + img->text->raw;
	size_t n = img->text->rawsize;
	uint64_t text_va = img->base + img->text->va;
	for (size_t i = 0; i + 7 <= n; i++) {
		uint64_t va = text_va + i;
		int rel_branch = (t[i] == 0xE8 || t[i] == 0xE9) && va + 5 + (int64_t)(int32_t)rd32(t + i + 1) == target;
		int rip_lea = (t[i] & 0xF8) == 0x48 && t[i + 1] == 0x8D && (t[i + 2] & 0xC7) == 0x05 &&
		              va + 7 + (int64_t)(int32_t)rd32(t + i + 3) == target;
		if (rel_branch || rip_lea) {
			add_unique(out, func_start(img, va));
		}
	}
}

static int share_caller(const struct image *img, uint64_t a, uint64_t b) {
	struct func_list ca = {0}, cb = {0};
	find_referrers(img, a, &ca);
	find_referrers(img, b, &cb);
	for (int i = 0; i < ca.n; i++) {
		if (contains(&cb, ca.start[i])) {
			return 1;
		}
	}
	return 0;
}

// Does [start, end) contain "mov r64, imm64" with this immediate?
static int has_imm64(const struct image *img, uint64_t start, uint64_t end, uint64_t value) {
	const uint8_t *p = va_ptr(img, start, end - start);
	if (!p) {
		return 0;
	}
	for (size_t i = 0; i + 10 <= end - start; i++) {
		if ((p[i] & 0xF8) == 0x48 && p[i + 1] >= 0xB8 && p[i + 1] <= 0xBF && rd64(p + i + 2) == value) {
			return 1;
		}
	}
	return 0;
}

static void find_murmur(const struct image *img, struct func_list *out) {
	const uint8_t *t = img->data + img->text->raw;
	size_t n = img->text->rawsize;
	uint64_t text_va = img->base + img->text->va;
	for (size_t i = 0; i + 10 <= n; i++) {
		if ((t[i] & 0xF8) != 0x48 || t[i + 1] < 0xB8 || t[i + 1] > 0xBF || rd64(t + i + 2) != MURMUR_C1) {
			continue;
		}
		uint64_t start, end;
		if (func_bounds(img, text_va + i, &start, &end) && has_imm64(img, start, end, MURMUR_C2)) {
			add_unique(out, start);
		}
	}
}

// Target of the first direct call in a function, or 0.
static uint64_t first_call(const struct image *img, uint64_t func) {
	uint64_t start, end;
	if (!func_bounds(img, func, &start, &end)) {
		return 0;
	}
	cs_insn *insn = cs_malloc(cs);
	uint64_t pc = start, target = 0;
	while (pc < end && disasm(img, pc, insn)) {
		if (insn->id == X86_INS_CALL && x86(insn)->operands[0].type == X86_OP_IMM) {
			target = (uint64_t)x86(insn)->operands[0].imm;
			break;
		}
		pc += insn->size;
	}
	cs_free(insn, 1);
	return target;
}

static void print_list(const char *label, const struct func_list *l) {
	printf("%s:", label);
	for (int i = 0; i < l->n; i++) {
		printf(" 0x%llx", (unsigned long long)l->start[i]);
	}
	printf("\n");
}

int main(int argc, char **argv) {
	if (argc != 3) {
		fprintf(stderr, "usage: %s <exe> <out_crypt.cfg>\n", argv[0]);
		return 2;
	}
	struct image img = {0};
	if (load_image(argv[1], &img) != 0) {
		return 1;
	}
	if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) {
		fprintf(stderr, "capstone init failed\n");
		return 1;
	}
	cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);

	struct func_list blocks = {0}, folders = {0}, murmurs = {0};
	find_table_users(&img, TABLES_BYTES, is_permutation_tables, &blocks);
	find_table_users(&img, FOLD_TABLE_BYTES, is_fold_table, &folders);
	find_murmur(&img, &murmurs);
	print_list("block functions", &blocks);
	print_list("fold-table users", &folders);
	print_list("murmur functions", &murmurs);

	// The name hashes are a pair: folded (fold table) and raw (no table), same first call (strlen),
	// called from a common dispatcher.
	uint64_t folded = 0, raw = 0, strlen_va = 0;
	int pairs = 0;
	for (int i = 0; i < murmurs.n; i++) {
		uint64_t f = murmurs.start[i], call_f = first_call(&img, f);
		if (!contains(&folders, f) || !call_f) {
			continue;
		}
		for (int j = 0; j < murmurs.n; j++) {
			uint64_t r = murmurs.start[j];
			if (contains(&folders, r) || first_call(&img, r) != call_f || !share_caller(&img, f, r)) {
				continue;
			}
			printf("name-hash pair: folded 0x%llx raw 0x%llx strlen 0x%llx\n", (unsigned long long)f,
			       (unsigned long long)r, (unsigned long long)call_f);
			folded = f;
			raw = r;
			strlen_va = call_f;
			pairs++;
		}
	}

	if (blocks.n < 2 || pairs != 1) {
		fprintf(stderr, "expected >= 2 block functions and 1 name-hash pair (found %d, %d); not writing %s\n",
		        blocks.n, pairs, argv[2]);
		return 1;
	}
	FILE *f = fopen(argv[2], "w");
	if (!f) {
		perror(argv[2]);
		return 1;
	}
	fprintf(f, "# generated by cryptfind from %s\n", argv[1]);
	// Candidates only: which one is the TOC cipher and which the file cipher is decided by
	// decrypting real data (rpf9 Python tools), because several cipher variants share this shape.
	for (int i = 0; i < blocks.n; i++) {
		fprintf(f, "block_function 0x%llx\n", (unsigned long long)blocks.start[i]);
	}
	fprintf(f, "murmur_folded 0x%llx\nmurmur_raw 0x%llx\nstrlen 0x%llx\n", (unsigned long long)folded,
	        (unsigned long long)raw, (unsigned long long)strlen_va);
	fclose(f);
	cs_close(&cs);
	free(img.data);
	return 0;
}

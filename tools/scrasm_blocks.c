// scrasm_dis: data blocks of a script resource, their typed values and their text form.
//
// The block list and every pointer come from the script loader (PS5 sub_6E3CD00, pgBase
// sub_AB31A0); sizes from the count fields the runtime reads. See SCRASM.md, "Resource layout".
#include <stdlib.h>
#include <string.h>

#include "scrasm_dis.h"

#define CHUNK_UNIT 0x10000ull // resource chunks are 64 KiB units plus one tail chunk
#define MAX_ALIGN 16
#define ROW_BYTES 16
#define PAGEMAP_HEADER 16 // pgBase page map: +8 u8 chunk count, +9 u8 physical count, entries at +16
#define PAGEMAP_ENTRY 8
#define PAGEMAP_COUNT 8
#define TYPEREC_SIZE 20
#define TYPEREC_COUNT_FIRST 0xCC // seven group counts, +0xCC..+0xE4 (sub_8AB72E0)
#define TYPEREC_COUNT_LAST 0xE4
#define PTR_SIZE 8
#define U32_SIZE 4

enum { SZ_HEADER, SZ_PAGEMAP, SZ_RECORDS, SZ_U32, SZ_TYPERECS, SZ_CONTENT };

typedef struct {
	int field;        // header pointer
	const char *name;
	int rule;         // SZ_*
	int rec;          // record size (SZ_RECORDS, SZ_CONTENT)
	int size_field;   // u32 count (SZ_RECORDS) or byte size (SZ_U32)
	int count_a;      // u32 count fields rewritten by scrasm (0 = none)
	int count_b;
} FieldDef;

static const FieldDef FIELDS[] = {
	{0x08, "pagemap", SZ_PAGEMAP, 0, 0, 0, 0},
	{0x30, "classes", SZ_RECORDS, 136, 0x2C, 0x28, 0x2C},
	{0x40, "array40", SZ_RECORDS, 16, 0x3C, 0x38, 0x3C},
	{0x50, "array50", SZ_RECORDS, 16, 0x4C, 0x48, 0x4C},
	{0x60, "funcrecs", SZ_RECORDS, 32, 0x5C, 0x58, 0x5C},
	{0x70, "array70", SZ_RECORDS, 24, 0x6C, 0x68, 0x6C},
	{0x80, "array80", SZ_RECORDS, 16, 0x7C, 0x78, 0x7C},
	{0x90, "array90", SZ_RECORDS, 32, 0x8C, 0x88, 0x8C},
	{0x98, "ranges", SZ_CONTENT, 8, 0, 0, 0},
	{0xA0, "typerecs", SZ_TYPERECS, TYPEREC_SIZE, 0, 0, 0},
	{0xA8, "natives64", SZ_RECORDS, 8, 0xB8, 0xB8, 0},
	{0xB0, "natives32", SZ_RECORDS, 4, 0xB8, 0, 0},
	{0xE8, "code", SZ_U32, 1, 0xF8, 0, 0},
	{0xF0, "data", SZ_U32, 1, 0xFC, 0, 0},
	{0x100, "entries", SZ_CONTENT, 12, 0, 0, 0},
	{0x148, "pages", SZ_RECORDS, 24, 0x144, 0x140, 0x144},
	{0x170, "block170", SZ_U32, 1, 0x168, 0, 0},
};
#define NFIELDS ((int)(sizeof(FIELDS) / sizeof(FIELDS[0])))

// Pointer fields of a 136-byte class record (loader) and of the +0x40 array's 16-byte entries.
static const int CLASS_PTRS[] = {0x28, 0x38, 0x40, 0x48, 0x50, 0x58, 0x60};
#define ARRAY40_ENTRY 16

static const FieldDef *field_def(int field) {
	for (int i = 0; i < NFIELDS; i++) {
		if (FIELDS[i].field == field) {
			return &FIELDS[i];
		}
	}
	return NULL;
}

static uint64_t round_up(uint64_t v, uint64_t unit) { return (v + unit - 1) / unit * unit; }

static int is_zero(const uint8_t *p, uint64_t n) {
	for (uint64_t i = 0; i < n; i++) {
		if (p[i]) {
			return 0;
		}
	}
	return 1;
}

static int cmp_block(const void *a, const void *b) {
	const Block *x = a, *y = b;
	if (x->start != y->start) {
		return (x->start > y->start) - (x->start < y->start);
	}
	return x->field - y->field;
}

static int cmp_u64(const void *a, const void *b) {
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return (x > y) - (x < y);
}

// Content size of a block without a size field: up to its last non-zero byte before `limit`,
// rounded up to whole records.
static uint64_t content_size(const Script *s, uint64_t start, uint64_t limit, int rec) {
	uint64_t end = limit;
	while (end > start && s->d[end - 1] == 0) {
		end--;
	}
	return round_up(end - start, (uint64_t)rec);
}

static uint64_t block_size(const Script *s, const Block *b, uint64_t next_start) {
	const FieldDef *f = field_def(b->field);
	const uint8_t *d = s->d;
	uint64_t n = 0;
	if (b->field == 0) {
		return SA_HEADER_SIZE;
	}
	switch (f->rule) {
	case SZ_PAGEMAP:
		return b->start + PAGEMAP_HEADER > s->size
		           ? 0
		           : PAGEMAP_HEADER + PAGEMAP_ENTRY * (uint64_t)(d[b->start + 8] + d[b->start + 9]);
	case SZ_RECORDS: return (uint64_t)f->rec * sa_rd32(d + f->size_field);
	case SZ_U32: return sa_rd32(d + f->size_field);
	case SZ_TYPERECS:
		for (int o = TYPEREC_COUNT_FIRST; o <= TYPEREC_COUNT_LAST; o += 4) {
			n += sa_rd32(d + o);
		}
		return n * TYPEREC_SIZE;
	default: return content_size(s, b->start, next_start, f->rec);
	}
}

static int add_header_blocks(Script *s) {
	s->blocks[0] = (Block){0, SA_HEADER_SIZE, 0, "header", MAX_ALIGN, 0, 0};
	s->nblocks = 1;
	for (int i = 0; i < NFIELDS; i++) {
		uint64_t v = sa_rd64(s->d + FIELDS[i].field);
		if (v == 0) {
			continue;
		}
		uint64_t t = sa_file_ptr(s, v, 0);
		if (t == NO_OFFSET || t < SA_HEADER_SIZE) {
			return sa_fail(s, "header +0x%x pointer 0x%llx is outside the file", FIELDS[i].field,
			               (unsigned long long)v);
		}
		s->blocks[s->nblocks++] = (Block){t, 0, FIELDS[i].field, FIELDS[i].name, 0, 0, 0};
	}
	qsort(s->blocks, (size_t)s->nblocks, sizeof(Block), cmp_block);
	return 0;
}

// Sizes; blocks of size 0 (empty arrays) are dropped: their pointer stays a label.
static int size_blocks(Script *s) {
	int n = 0;
	for (int i = 0; i < s->nblocks; i++) {
		Block *b = &s->blocks[i];
		uint64_t next = s->size;
		for (int k = i + 1; k < s->nblocks; k++) {
			if (s->blocks[k].start > b->start) {
				next = s->blocks[k].start;
				break;
			}
		}
		b->size = block_size(s, b, next);
		if (b->size > s->size - b->start) {
			return sa_fail(s, "block %s at 0x%llx (0x%llx bytes) runs past the end of the file", b->name,
			               (unsigned long long)b->start, (unsigned long long)b->size);
		}
		if (b->size == 0) {
			continue;
		}
		if (n > 0 && s->blocks[n - 1].start == b->start) {
			return sa_fail(s, "blocks %s and %s both start at 0x%llx", s->blocks[n - 1].name, b->name,
			               (unsigned long long)b->start);
		}
		s->blocks[n++] = *b;
	}
	s->nblocks = n;
	return 0;
}

// Gaps between blocks are alignment padding (< 16 bytes, zero) or the padding before the tail chunk,
// which starts at the last 64 KiB boundary of a file that is not a multiple of 64 KiB.
static int check_tiling(Script *s) {
	s->chunks = s->size > CHUNK_UNIT && s->size % CHUNK_UNIT ? 2 : 1;
	uint64_t boundary = s->chunks == 2 ? s->size / CHUNK_UNIT * CHUNK_UNIT : 0, end = 0;
	int have_tail = 0;
	for (int i = 0; i < s->nblocks; i++) {
		Block *b = &s->blocks[i];
		if (b->start < end) {
			return sa_fail(s, "block %s at 0x%llx overlaps the previous block (ends 0x%llx)", b->name,
			               (unsigned long long)b->start, (unsigned long long)end);
		}
		if (!is_zero(s->d + end, b->start - end)) {
			return sa_fail(s, "non-zero bytes between blocks at 0x%llx..0x%llx", (unsigned long long)end,
			               (unsigned long long)b->start);
		}
		b->tail = boundary && b->start == boundary;
		have_tail |= b->tail;
		if (b->start - end >= MAX_ALIGN && !b->tail) {
			return sa_fail(s, "gap of 0x%llx bytes before block %s is not chunk padding",
			               (unsigned long long)(b->start - end), b->name);
		}
		if (boundary && b->start < boundary && b->start + b->size > boundary) {
			return sa_fail(s, "block %s crosses the chunk boundary 0x%llx", b->name, (unsigned long long)boundary);
		}
		b->align = b->start ? (int)(b->start & (~b->start + 1)) : MAX_ALIGN;
		b->align = b->align > MAX_ALIGN ? MAX_ALIGN : b->align;
		end = b->start + b->size;
	}
	if (boundary && !have_tail) {
		return sa_fail(s, "no block starts at the chunk boundary 0x%llx", (unsigned long long)boundary);
	}
	s->pad64k = s->size - end >= MAX_ALIGN;
	if ((s->pad64k && (s->chunks != 1 || s->size % CHUNK_UNIT)) || !is_zero(s->d + end, s->size - end)) {
		return sa_fail(s, "unexpected 0x%llx bytes after the last block", (unsigned long long)(s->size - end));
	}
	return 0;
}

// The page map in its file form: zero except the chunk count at +8.
static void mark_pagemap(Script *s) {
	for (int i = 0; i < s->nblocks; i++) {
		Block *b = &s->blocks[i];
		if (b->field != 0x08) {
			continue;
		}
		const uint8_t *m = s->d + b->start;
		b->pagemap = m[PAGEMAP_COUNT] == s->chunks && is_zero(m, PAGEMAP_COUNT) &&
		             is_zero(m + PAGEMAP_COUNT + 1, b->size - PAGEMAP_COUNT - 1);
	}
}

int sa_find_blocks(Script *s) {
	if (add_header_blocks(s) != 0 || size_blocks(s) != 0 || check_tiling(s) != 0) {
		return -1;
	}
	mark_pagemap(s);
	return 0;
}

// ---- typed values

static const Block *block_of_field(const Script *s, int field) {
	for (int i = 0; i < s->nblocks; i++) {
		if (s->blocks[i].field == field) {
			return &s->blocks[i];
		}
	}
	return NULL;
}

static int block_index(const Script *s, const Block *b) { return (int)(b - s->blocks); }

static void add_item(Script *s, Item it) {
	s->items = realloc(s->items, sizeof(Item) * (s->nitems + 1));
	s->items[s->nitems++] = it;
}

static int add_pointer(Script *s, uint64_t off) {
	uint64_t v = sa_rd64(s->d + off);
	if (v == 0) {
		return 0;
	}
	uint64_t t = sa_file_ptr(s, v, 0);
	if (t == NO_OFFSET) {
		return sa_fail(s, "pointer at 0x%llx (0x%llx) is outside the file", (unsigned long long)off,
		               (unsigned long long)v);
	}
	add_item(s, (Item){off, IT_PTR, t, -1, 0});
	return 0;
}

static int add_code32(Script *s, uint64_t off) {
	uint32_t v = sa_rd32(s->d + off);
	if (v == SA_NO_CODE) {
		return 0;
	}
	if (sa_code_label(s, v, off) != 0) {
		return -1;
	}
	add_item(s, (Item){off, IT_CODE32, v, -1, 0});
	return 0;
}

static int collect_header_items(Script *s) {
	for (int i = 0; i < NFIELDS; i++) {
		const FieldDef *f = &FIELDS[i];
		if (add_pointer(s, (uint64_t)f->field) != 0) {
			return -1;
		}
		const Block *b = block_of_field(s, f->field);
		if (!b) {
			continue;
		}
		if (f->rule == SZ_U32) {
			add_item(s, (Item){(uint64_t)f->size_field, IT_SIZE32, 0, block_index(s, b), 0});
		}
		int counts[2] = {f->count_a, f->count_b};
		for (int k = 0; k < 2; k++) {
			if (counts[k] && sa_rd32(s->d + counts[k]) * (uint64_t)f->rec == b->size) {
				add_item(s, (Item){(uint64_t)counts[k], IT_COUNT32, 0, block_index(s, b), (uint32_t)f->rec});
			}
		}
	}
	return add_code32(s, SA_HDR_TRAILER) || add_code32(s, SA_HDR_FUNC2) ? -1 : 0;
}

// Class records: loader-relocated pointers, and page-0 method-table entries (code offsets).
static int collect_class_items(Script *s) {
	const Block *b = block_of_field(s, SA_HDR_CLASS_TABLE);
	for (uint64_t rec = b ? b->start : 0; b && rec < b->start + b->size; rec += SA_CLASS_RECORD_SIZE) {
		for (size_t k = 0; k < sizeof(CLASS_PTRS) / sizeof(CLASS_PTRS[0]); k++) {
			if (add_pointer(s, rec + (uint64_t)CLASS_PTRS[k]) != 0) {
				return -1;
			}
		}
		uint32_t count = sa_rd16(s->d + rec + SA_CLASS_METHOD_COUNT);
		uint64_t methods = sa_rd64(s->d + rec + SA_CLASS_METHODS);
		uint64_t at = sa_file_ptr(s, methods, 8ull * count);
		if (count == 0 || methods == 0) {
			continue;
		}
		if (at == NO_OFFSET) {
			return sa_fail(s, "method table of the class record at 0x%llx is outside the file",
			               (unsigned long long)rec);
		}
		for (uint32_t k = 0; k < count; k++) {
			uint64_t t = sa_rd64(s->d + at + 8ull * k);
			if (t != 0 && (t >> 32 & 0xFF) == 0 && add_code32(s, at + 8ull * k) != 0) {
				return -1;
			}
		}
	}
	return 0;
}

static int collect_record_items(Script *s) {
	const Block *b = block_of_field(s, 0x40);
	for (uint64_t at = b ? b->start : 0; b && at < b->start + b->size; at += ARRAY40_ENTRY) {
		if (add_pointer(s, at) != 0) {
			return -1;
		}
	}
	b = block_of_field(s, SA_HDR_FUNC_RECS);
	for (uint64_t at = b ? b->start : 0; b && at < b->start + b->size; at += SA_FUNC_REC_SIZE) {
		if (add_code32(s, at + SA_FUNC_REC_CODE) != 0) {
			return -1;
		}
	}
	b = block_of_field(s, SA_HDR_ENTRIES);
	for (uint64_t at = b ? b->start : 0; b && at < b->start + b->size; at += SA_ENTRY_SIZE) {
		if (sa_rd32(s->d + at + SA_ENTRY_MARK) > 1) {
			return sa_fail(s, "entry record at 0x%llx has 0x%x where 0 or 1 is expected", (unsigned long long)at,
			               sa_rd32(s->d + at + SA_ENTRY_MARK));
		}
		if (add_code32(s, at + SA_ENTRY_CODE) != 0) {
			return -1;
		}
	}
	return 0;
}

static int item_len(const Item *it) { return it->kind == IT_PTR ? PTR_SIZE : U32_SIZE; }

static int cmp_item(const void *a, const void *b) {
	const Item *x = a, *y = b;
	return (x->off > y->off) - (x->off < y->off);
}

// Block holding [off, off + len), or -1.
static int block_at(const Script *s, uint64_t off, uint64_t len) {
	for (int i = 0; i < s->nblocks; i++) {
		const Block *b = &s->blocks[i];
		if (off >= b->start && off + len <= b->start + b->size) {
			return i;
		}
	}
	return -1;
}

// Sorted, repeats (shared method tables) dropped; each value inside one data block, none overlapping.
static int check_items(Script *s) {
	qsort(s->items, (size_t)s->nitems, sizeof(Item), cmp_item);
	int n = 0;
	for (int i = 0; i < s->nitems; i++) {
		Item *it = &s->items[i];
		if (n > 0 && s->items[n - 1].off == it->off && s->items[n - 1].kind == it->kind) {
			continue;
		}
		if (n > 0 && s->items[n - 1].off + (uint64_t)item_len(&s->items[n - 1]) > it->off) {
			return sa_fail(s, "typed values at 0x%llx and 0x%llx overlap", (unsigned long long)s->items[n - 1].off,
			               (unsigned long long)it->off);
		}
		int b = block_at(s, it->off, (uint64_t)item_len(it));
		if (b < 0 || s->blocks[b].field == SA_HDR_CODE || s->blocks[b].pagemap) {
			return sa_fail(s, "typed value at 0x%llx is not inside a data block", (unsigned long long)it->off);
		}
		s->items[n++] = *it;
	}
	s->nitems = n;
	return 0;
}

static int is_block_start(const Script *s, uint64_t off) {
	for (int i = 0; i < s->nblocks; i++) {
		if (s->blocks[i].start == off) {
			return 1;
		}
	}
	return 0;
}

// Pointer targets inside blocks become labels; a target must lie in a data block (or at its end).
static int collect_labels(Script *s) {
	s->labels = malloc(sizeof(uint64_t) * (s->nitems + 1));
	for (int i = 0; i < s->nitems; i++) {
		const Item *it = &s->items[i];
		if (it->kind != IT_PTR || is_block_start(s, it->target)) {
			continue;
		}
		int b = block_at(s, it->target, 0);
		if (b < 0 || s->blocks[b].field == SA_HDR_CODE) {
			return sa_fail(s, "pointer at 0x%llx targets 0x%llx, which is not inside a data block",
			               (unsigned long long)it->off, (unsigned long long)it->target);
		}
		s->labels[s->nlabels++] = it->target;
	}
	qsort(s->labels, (size_t)s->nlabels, sizeof(uint64_t), cmp_u64);
	int n = 0;
	for (int i = 0; i < s->nlabels; i++) {
		if (n == 0 || s->labels[n - 1] != s->labels[i]) {
			s->labels[n++] = s->labels[i];
		}
	}
	s->nlabels = n;
	return 0;
}

int sa_collect_items(Script *s) {
	if (collect_header_items(s) || collect_class_items(s) || collect_record_items(s) || check_items(s)) {
		return -1;
	}
	return collect_labels(s);
}

// ---- text

static void target_name(const Script *s, uint64_t t, char *buf, size_t n) {
	for (int i = 0; i < s->nblocks; i++) {
		if (s->blocks[i].start == t) {
			snprintf(buf, n, "%s", s->blocks[i].name);
			return;
		}
	}
	snprintf(buf, n, "D_%06llx", (unsigned long long)t);
}

static void write_item(const Script *s, const Item *it, FILE *out) {
	char name[32];
	switch (it->kind) {
	case IT_PTR:
		target_name(s, it->target, name, sizeof(name));
		fprintf(out, "    ptr %s\n", name);
		break;
	case IT_CODE32:
		sa_label_name(s, (uint32_t)it->target, name, sizeof(name));
		fprintf(out, "    code32 %s\n", name);
		break;
	case IT_SIZE32: fprintf(out, "    size32 %s\n", s->blocks[it->block].name); break;
	default: fprintf(out, "    count32 %s %u\n", s->blocks[it->block].name, it->rec); break;
	}
}

static void write_bytes(const Script *s, uint64_t from, uint64_t to, FILE *out) {
	uint64_t zeros = 0;
	for (uint64_t at = from; at < to;) {
		uint64_t end = (at / ROW_BYTES + 1) * ROW_BYTES;
		end = end < to ? end : to;
		if (is_zero(s->d + at, end - at)) {
			zeros += end - at;
			at = end;
			continue;
		}
		if (zeros) {
			fprintf(out, "    zero 0x%llx\n", (unsigned long long)zeros);
			zeros = 0;
		}
		fprintf(out, "    data");
		for (uint64_t i = at; i < end; i++) {
			fprintf(out, " %02x", s->d[i]);
		}
		fprintf(out, "    ; %06llx\n", (unsigned long long)at);
		at = end;
	}
	if (zeros) {
		fprintf(out, "    zero 0x%llx\n", (unsigned long long)zeros);
	}
}

// Bytes, typed values and labels of one data block, in file order.
static void write_stream(const Script *s, const Block *b, FILE *out) {
	uint64_t end = b->start + b->size, at = b->start;
	int item = 0, label = 0;
	while (item < s->nitems && s->items[item].off < b->start) {
		item++;
	}
	while (label < s->nlabels && s->labels[label] < b->start) {
		label++;
	}
	while (at < end) {
		if (label < s->nlabels && s->labels[label] == at) {
			fprintf(out, "D_%06llx:\n", (unsigned long long)s->labels[label++]);
			continue;
		}
		if (item < s->nitems && s->items[item].off == at) {
			write_item(s, &s->items[item], out);
			at += (uint64_t)item_len(&s->items[item++]);
			continue;
		}
		uint64_t next = end;
		next = item < s->nitems && s->items[item].off < next ? s->items[item].off : next;
		next = label < s->nlabels && s->labels[label] < next ? s->labels[label] : next;
		write_bytes(s, at, next, out);
		at = next;
	}
	for (; label < s->nlabels && s->labels[label] == end && !is_block_start(s, end); label++) {
		fprintf(out, "D_%06llx:\n", (unsigned long long)end);
	}
}

static void write_header_notes(const Script *s, FILE *out) {
	fprintf(out, "; scrasm text, source %s\n", s->path);
	fprintf(out, "; header +0x10 name hash 0x%08x, +0x18 type 0x%x, %d resource chunk(s)%s\n",
	        sa_rd32(s->d + 0x10), sa_rd32(s->d + SA_HDR_TYPE), s->chunks, s->pad64k ? ", padded to 64 KiB" : "");
	fprintf(out, "; blocks in file order:\n");
	for (int i = 0; i < s->nblocks; i++) {
		const Block *b = &s->blocks[i];
		fprintf(out, ";   %-10s +0x%03x  at 0x%08llx  size 0x%llx%s\n", b->name, b->field,
		        (unsigned long long)b->start, (unsigned long long)b->size, b->tail ? "  (tail chunk)" : "");
	}
}

void sa_write_blocks(const Script *s, FILE *out) {
	write_header_notes(s, out);
	fprintf(out, "format 2\n");
	uint64_t end = 0;
	for (int i = 0; i < s->nblocks; i++) {
		const Block *b = &s->blocks[i];
		if (b->tail) {
			fprintf(out, "chunk\n");
		}
		int code = b->field == SA_HDR_CODE;
		uint64_t pad = b->tail ? 0 : b->start - round_up(end, (uint64_t)b->align);
		fprintf(out, "%s %s pad 0x%llx align %d    ; at 0x%llx, 0x%llx bytes\n", code ? "code" : "block", b->name,
		        (unsigned long long)pad, b->align, (unsigned long long)b->start, (unsigned long long)b->size);
		if (code) {
			sa_write_code(s, out);
		} else if (b->pagemap) {
			fprintf(out, "    pagemap\n");
		} else {
			write_stream(s, b, out);
		}
		fprintf(out, "end\n");
		end = b->start + b->size;
	}
	if (s->pad64k) {
		fprintf(out, "fileend pad64k\n");
	} else {
		fprintf(out, "fileend tail 0x%llx\n", (unsigned long long)(s->size - end));
	}
}

// Decrypted RPF9 table parsing (port of rpf9_toc.py) and per-file encryption records
// (port of rpf9_filecrypt.FileRecord). A table buffer is the raw 0x40-byte header followed by the
// decrypted bytes, as stored in the nested <base>.toc.bin files.
#ifndef RPF9_TABLE_H
#define RPF9_TABLE_H

#include <stdint.h>
#include <string.h>

#define RPF9_DESCRIPTOR_SIZE 24
#define RPF9_LOCATION_RESOURCE 0xBA180AFB232D1B4Bull
#define RPF9_LOCATION_WIDE 0x33F70DFAF2C50989ull
#define RPF9_LOCATION_COMPACT 0x4EAA16DD829995BCull
#define RPF9_ENCRYPTION_RECORD 0x286030A358A789FBull
#define RPF9_RECORD_SIZE 64
#define RPF9_MASK_40_BITS_X16 0xFFFFFFFFFF0ull

struct rpf9_table {
	const uint8_t *buf;
	size_t len;
	uint32_t toc_end, trailing_start, section2_size, rows;
	uint16_t section1_count, column_count, trailing_columns;
	uint8_t index_width, align16;
	size_t descriptors, row_index, values, trailing_index, trailing_values;
};

struct rpf9_location {
	uint64_t offset, stored, decoded; // offset is relative to the archive that owns the table
	uint64_t system;                  // bytes of a resource's first part, which is chunked by itself; 0 for other files
	int valid;
};

static inline uint16_t t_rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static inline uint32_t t_rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline uint64_t t_rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static inline size_t t_align(size_t v, size_t a) { return (v + a - 1) & ~(a - 1); }

// Returns 0 on success, -1 if the buffer is not a usable RPF9 table.
static inline int rpf9_table_open(struct rpf9_table *t, const uint8_t *buf, size_t len) {
	memset(t, 0, sizeof(*t));
	if (len < 0x40 || memcmp(buf, "9FPR", 4)) {
		return -1;
	}
	t->buf = buf;
	t->len = len;
	t->toc_end = t_rd32(buf + 4);
	t->trailing_start = t_rd32(buf + 8);
	t->section1_count = t_rd16(buf + 26);
	t->section2_size = t_rd32(buf + 28);
	t->column_count = t_rd16(buf + 32);
	t->trailing_columns = t_rd16(buf + 34);
	t->rows = t_rd32(buf + 36);
	t->index_width = buf[44];
	t->align16 = buf[45] & 1;
	if ((t->index_width != 1 && t->index_width != 2 && t->index_width != 4) ||
	    t->trailing_columns > t->column_count) {
		return -1;
	}
	size_t a = t->align16, mask = a ? 16 : 8;
	size_t section1 = a ? t_align(64, 16) : t_align(64, 4);
	size_t section2 = (section1 + 8 * (size_t)t->section1_count + 8 * a + 7) & ~(mask - 1);
	t->descriptors = (section2 + t->section2_size + 8 * a + 7) & ~(mask - 1);
	size_t w = t->index_width, main_columns = t->column_count - t->trailing_columns;
	t->row_index = t_align(t->descriptors + RPF9_DESCRIPTOR_SIZE * (size_t)t->column_count, w);
	t->values = t_align(t->row_index + w * t->rows * main_columns, 8);
	t->trailing_index = t_align(t->trailing_start, w);
	t->trailing_values = t_align(t->trailing_index + w * t->rows * t->trailing_columns, 8);
	if (t->descriptors + RPF9_DESCRIPTOR_SIZE * (size_t)t->column_count > len) {
		return -1;
	}
	return 0;
}

static inline int rpf9_column_index(const struct rpf9_table *t, uint64_t name_hash) {
	for (int i = 0; i < t->column_count; i++) {
		if (t_rd64(t->buf + t->descriptors + RPF9_DESCRIPTOR_SIZE * (size_t)i) == name_hash) {
			return i;
		}
	}
	return -1;
}

// Value bytes of (row, column), or NULL when the row lacks the attribute. *size = element size.
static inline const uint8_t *rpf9_value(const struct rpf9_table *t, uint32_t row, int column, size_t *size) {
	size_t main_columns = t->column_count - t->trailing_columns, index_base, values_base, in_table, width;
	if ((size_t)column >= main_columns) {
		index_base = t->trailing_index;
		values_base = t->trailing_values;
		in_table = column - main_columns;
		width = t->trailing_columns;
	} else {
		index_base = t->row_index;
		values_base = t->values;
		in_table = column;
		width = main_columns;
	}
	size_t w = t->index_width, position = index_base + w * (in_table + width * row);
	if (position + w > t->len) {
		return NULL;
	}
	uint32_t index = w == 1 ? t->buf[position] : w == 2 ? t_rd16(t->buf + position) : t_rd32(t->buf + position);
	if ((w == 1 && index == 0xFF) || (w == 2 && index == 0xFFFF)) {
		return NULL; // 4-byte indexes have no "absent" value
	}
	const uint8_t *d = t->buf + t->descriptors + RPF9_DESCRIPTOR_SIZE * (size_t)column;
	uint32_t data_offset = t_rd32(d + 12);
	uint16_t element_size = t_rd16(d + 16);
	size_t start = values_base + data_offset + (size_t)index * element_size;
	if (start + element_size > t->len) {
		return NULL;
	}
	*size = element_size;
	return t->buf + start;
}

static inline struct rpf9_location rpf9_decode_location(uint64_t name_hash, const uint8_t *r, size_t size) {
	struct rpf9_location l = {0};
	if (name_hash == RPF9_LOCATION_RESOURCE && size >= 18) {
		uint32_t system = t_rd32(r), graphics = t_rd32(r + 4);
		l.stored = 16ull * t_rd32(r + 8);
		l.offset = 16ull * t_rd32(r + 12);
		l.system = system & 0x7FFFFFF0u;
		l.decoded = l.system + (graphics & 0xFFFFFFF0u);
		l.valid = 1;
	} else if (name_hash == RPF9_LOCATION_WIDE && size >= 24) {
		l.offset = (16 * t_rd64(r)) & RPF9_MASK_40_BITS_X16;
		l.stored = (16 * t_rd64(r + 8)) & RPF9_MASK_40_BITS_X16;
		l.decoded = t_rd64(r + 16) & ((1ull << 44) - 1);
		l.valid = 1;
	} else if (name_hash == RPF9_LOCATION_COMPACT && size >= 16) {
		l.stored = 16ull * t_rd32(r);
		l.offset = 16ull * t_rd32(r + 4);
		l.decoded = t_rd64(r + 8) & ((1ull << 48) - 1);
		l.valid = 1;
	}
	return l;
}

static inline struct rpf9_location rpf9_location(const struct rpf9_table *t, uint32_t row) {
	static const uint64_t kinds[3] = {RPF9_LOCATION_RESOURCE, RPF9_LOCATION_WIDE, RPF9_LOCATION_COMPACT};
	struct rpf9_location none = {0};
	for (int k = 0; k < 3; k++) {
		int column = rpf9_column_index(t, kinds[k]);
		if (column < 0) {
			continue;
		}
		size_t size;
		const uint8_t *r = rpf9_value(t, row, column, &size);
		if (r) {
			return rpf9_decode_location(kinds[k], r, size);
		}
	}
	return none;
}

// ---- per-file encryption record -------------------------------------------------------------

#define RPF9_COUNTER_MODE 17
#define RPF9_MAX_RANGES 4096

struct rpf9_record {
	uint32_t key_id;
	uint16_t algorithm;
	uint8_t iv[16]; // big-endian 128-bit counter start
	uint64_t head, stripe, stripe_period, tail;
};

static inline void rpf9_record_parse(const uint8_t *r, struct rpf9_record *out) {
	out->key_id = t_rd32(r);
	out->algorithm = t_rd16(r + 4);
	memcpy(out->iv, r + 6, 16);
	out->head = t_rd64(r + 24);
	out->stripe = t_rd64(r + 32);
	out->stripe_period = t_rd64(r + 40);
	out->tail = t_rd64(r + 48);
}

// Byte ranges [start, end) of a payload of `size` bytes that are encrypted. Returns the count, or
// -1 if more than max ranges would be needed.
static inline int rpf9_record_ranges(const struct rpf9_record *r, uint64_t size, uint64_t (*ranges)[2], int max) {
	uint64_t head_end = r->head < size ? r->head : size;
	uint64_t tail_start = head_end;
	if (r->tail < size && size - r->tail > head_end) {
		tail_start = size - r->tail;
	}
	int n = 0;
	if (head_end > 0) {
		ranges[n][0] = 0;
		ranges[n++][1] = head_end;
	}
	uint64_t cycle = r->stripe + r->stripe_period;
	if (r->stripe && cycle) {
		for (uint64_t p = head_end; p < tail_start; p += cycle) {
			if (n >= max) {
				return -1;
			}
			ranges[n][0] = p;
			ranges[n++][1] = p + r->stripe < tail_start ? p + r->stripe : tail_start;
		}
	}
	if (tail_start < size) {
		if (n >= max) {
			return -1;
		}
		ranges[n][0] = tail_start;
		ranges[n++][1] = size;
	}
	return n;
}

#endif

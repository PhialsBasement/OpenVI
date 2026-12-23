// Shared RPF9 member decoding (zlib chunk chain) and index-TSV field parsing.
#ifndef RPF9_DECODE_H
#define RPF9_DECODE_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define RPF9_ALIGN 16
#define RPF9_CHUNK 0x10000u

static inline uint32_t rd32(const uint8_t *p) {
	uint32_t v;
	memcpy(&v, p, 4);
	return v;
}

static inline uint64_t rd64(const uint8_t *p) {
	uint64_t v;
	memcpy(&v, p, 8);
	return v;
}

static inline size_t next_nonzero(const uint8_t *data, size_t pos, size_t len) {
	while (pos < len) {
		size_t end = pos + RPF9_ALIGN < len ? pos + RPF9_ALIGN : len;
		for (size_t i = pos; i < end; i++) {
			if (data[i]) {
				return pos;
			}
		}
		pos += RPF9_ALIGN;
	}
	return len;
}

static inline int is_zlib(const uint8_t *d, size_t pos, size_t len) {
	if (pos + 1 >= len || d[pos] != 0x78) {
		return 0;
	}
	uint8_t b = d[pos + 1];
	return b == 0x01 || b == 0x5E || b == 0x9C || b == 0xDA;
}

// Inflate one stream; returns consumed input bytes and sets *produced, or -1.
static inline long inflate_one(const uint8_t *in, size_t avail, uint8_t *out, size_t out_cap, int wbits, size_t *produced) {
	z_stream s;
	memset(&s, 0, sizeof(s));
	if (inflateInit2(&s, wbits) != Z_OK) {
		return -1;
	}
	s.next_in = (Bytef *)in;
	s.avail_in = avail;
	s.next_out = out;
	s.avail_out = out_cap;
	int r = inflate(&s, Z_FINISH);
	long consumed = -1;
	if (r == Z_STREAM_END) {
		consumed = (long)(avail - s.avail_in);
		*produced = out_cap - s.avail_out;
	}
	inflateEnd(&s);
	return consumed;
}

// Decode a member (stored -> decoded bytes into out). Returns decoded length, or -1.
// system: bytes of a resource's first part, 0 for other files. Its parts are chunked separately, so a chunk that is stored
// as it is ends with its part.
static inline long decode_resource(const uint8_t *stored, size_t slen, size_t system, size_t dlen, uint8_t *out) {
	size_t start = next_nonzero(stored, 0, slen);
	int wbits = 15;
	if (!is_zlib(stored, start, slen)) {
		if (slen >= dlen) {
			memcpy(out, stored, dlen);
			return (long)dlen;
		}
		wbits = -15;
	}
	size_t pos = start, total = 0;
	while (total < dlen) {
		if (pos >= slen) {
			return -1;
		}
		size_t skip = next_nonzero(stored, pos, slen);
		size_t produced = 0;
		long used = -1;
		if (skip < slen && (wbits == -15 || is_zlib(stored, skip, slen))) {
			used = inflate_one(stored + skip, slen - skip, out + total, dlen - total, wbits, &produced);
		}
		if (used > 0) {
			total += produced;
			pos = (skip + used + RPF9_ALIGN - 1) & ~(size_t)(RPF9_ALIGN - 1);
			continue;
		}
		size_t left = (total < system && system < dlen ? system : dlen) - total;
		size_t n = left < RPF9_CHUNK ? left : RPF9_CHUNK;
		if (pos + n > slen) {
			n = slen - pos;
		}
		memcpy(out + total, stored + pos, n);
		total += n;
		pos = (pos + n + RPF9_ALIGN - 1) & ~(size_t)(RPF9_ALIGN - 1);
	}
	return (long)total;
}

static inline long decode_member(const uint8_t *stored, size_t slen, size_t dlen, uint8_t *out) {
	return decode_resource(stored, slen, 0, dlen, out);
}

// Pointer to tab-separated column col of line, or NULL.
static inline char *tsv_field(char *line, int col) {
	char *p = line;
	for (int i = 0; i < col; i++) {
		p = strchr(p, '\t');
		if (!p) {
			return NULL;
		}
		p++;
	}
	return p;
}

static inline uint64_t tsv_hex(char *line, int col) {
	char *p = tsv_field(line, col);
	return p ? strtoull(p, NULL, 16) : 0;
}

static inline void tsv_str(char *line, int col, char *dst, size_t cap) {
	char *p = tsv_field(line, col);
	dst[0] = 0;
	if (!p) {
		return;
	}
	size_t n = strcspn(p, "\t\n");
	if (n >= cap) {
		n = cap - 1;
	}
	memcpy(dst, p, n);
	dst[n] = 0;
}

#endif

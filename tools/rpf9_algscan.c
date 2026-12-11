// rpf9_algscan: count the per-file encryption algorithms (record column 0x286030A358A789FB, u16 at +4)
// in identity-form RPF9 archives (rpf9_patch.py toc-all), nested archives included. Identity-form tables
// decrypt as a running XOR: P[i] = C[i] ^ C[i-1], with C[-1] the 16 bytes at base+0x30.
//   gcc -O2 -o rpf9_algscan rpf9_algscan.c && ./rpf9_algscan ARCHIVE.rpf...
#define _FILE_OFFSET_BITS 64
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define HEADER_BYTES 0x40
#define IV_AT 0x30
#define MAX_TOC_BYTES (64u << 20)
#define DESCRIPTOR_SIZE 24
#define MAX_DEPTH 8
#define RECORD_COLUMN 0x286030A358A789FBull
#define LOCATION_RESOURCE 0xBA180AFB232D1B4Bull
#define LOCATION_WIDE 0x33F70DFAF2C50989ull
#define LOCATION_COMPACT 0x4EAA16DD829995BCull
#define MASK_40_X16 0xFFFFFFFFFF0ull

static uint64_t g_count[65536];
static char g_example[65536][160];

static uint16_t u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t u64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

typedef struct {
    uint8_t *buf;
    uint32_t size, rows, columns, trailing, width;
    uint32_t descriptors, row_index, values, trailing_index, trailing_values;
} Table;

static uint32_t align(uint32_t v, uint32_t a) { return (v + a - 1) & ~(a - 1); }

// Layout as rpf9_toc.Header.layout. Returns 0 on a bad header.
static int table_layout(Table *t) {
    const uint8_t *h = t->buf;
    uint32_t a = h[45] & 1, mask = a ? 16 : 8;
    uint32_t s1count = u16(h + 26), s2size = u32(h + 28), trailing_start = u32(h + 8);
    t->columns = u16(h + 32);
    t->trailing = u16(h + 34);
    t->rows = u32(h + 36);
    t->width = h[44];
    if ((t->width != 1 && t->width != 2 && t->width != 4) || t->trailing > t->columns) {
        return 0;
    }
    // The game rounds these two with +7 whatever the mask (sub_14087AFF0), not a true align-up.
    uint32_t section1 = 64;
    uint32_t section2 = (section1 + 8 * s1count + 8 * a + 7) & ~(mask - 1);
    t->descriptors = (section2 + s2size + 8 * a + 7) & ~(mask - 1);
    t->row_index = align(t->descriptors + DESCRIPTOR_SIZE * t->columns, t->width);
    t->values = align(t->row_index + t->width * t->rows * (t->columns - t->trailing), 8);
    t->trailing_index = align(trailing_start, t->width);
    t->trailing_values = align(t->trailing_index + t->width * t->rows * t->trailing, 8);
    return t->descriptors + DESCRIPTOR_SIZE * t->columns <= t->size;
}

static int column_of(const Table *t, uint64_t hash) {
    for (uint32_t i = 0; i < t->columns; i++) {
        if (u64(t->buf + t->descriptors + DESCRIPTOR_SIZE * i) == hash) {
            return (int)i;
        }
    }
    return -1;
}

// The value bytes of (row, column), or NULL when the row has none (rpf9_toc.Table.value).
static const uint8_t *value_of(const Table *t, uint32_t row, uint32_t column, uint32_t *size) {
    const uint8_t *d = t->buf + t->descriptors + DESCRIPTOR_SIZE * column;
    uint32_t data_offset = u32(d + 12), element = u16(d + 16);
    uint32_t main = t->columns - t->trailing, index_base, values_base, slot;
    if (column >= main) {
        index_base = t->trailing_index; values_base = t->trailing_values;
        slot = (column - main) + t->trailing * row;
    } else {
        index_base = t->row_index; values_base = t->values;
        slot = column + main * row;
    }
    uint64_t pos = index_base + (uint64_t)t->width * slot;
    if (pos + t->width > t->size) {
        return NULL;
    }
    uint32_t index = t->width == 1 ? t->buf[pos] : t->width == 2 ? u16(t->buf + pos) : u32(t->buf + pos);
    if ((t->width == 1 && index == 0xFF) || (t->width == 2 && index == 0xFFFF)) {
        return NULL;
    }
    uint64_t start = values_base + data_offset + (uint64_t)index * element;
    if (start + element > t->size) {
        return NULL;
    }
    *size = element;
    return t->buf + start;
}

// Member offset (relative to the archive) and stored size; 0 when the row has no location.
static int location_of(const Table *t, uint32_t row, uint64_t *offset, uint64_t *stored) {
    static const uint64_t kinds[3] = {LOCATION_RESOURCE, LOCATION_WIDE, LOCATION_COMPACT};
    for (int k = 0; k < 3; k++) {
        int c = column_of(t, kinds[k]);
        uint32_t size;
        const uint8_t *r = c < 0 ? NULL : value_of(t, row, (uint32_t)c, &size);
        if (!r) {
            continue;
        }
        if (k == 0) { *stored = 16ull * u32(r + 8); *offset = 16ull * u32(r + 12); }
        if (k == 1) { *offset = (16 * u64(r)) & MASK_40_X16; *stored = (16 * u64(r + 8)) & MASK_40_X16; }
        if (k == 2) { *stored = 16ull * u32(r); *offset = 16ull * u32(r + 4); }
        return 1;
    }
    return 0;
}

static int read_table(int fd, uint64_t base, Table *t) {
    uint8_t head[HEADER_BYTES];
    if (pread(fd, head, sizeof head, base) != sizeof head || memcmp(head, "9FPR", 4) != 0) {
        return 0;
    }
    uint32_t toc_end = u32(head + 4);
    if (toc_end <= HEADER_BYTES || toc_end > MAX_TOC_BYTES || (toc_end - HEADER_BYTES) % 16) {
        return 0;
    }
    uint8_t *raw = malloc(toc_end);
    if (!raw || pread(fd, raw, toc_end, base) != (ssize_t)toc_end) {
        free(raw);
        return 0;
    }
    t->buf = malloc(toc_end);
    memcpy(t->buf, raw, HEADER_BYTES);
    for (uint32_t i = HEADER_BYTES; i < toc_end; i++) {
        t->buf[i] = raw[i] ^ raw[i - 16];      // C[i-1] of the first block is the IV at 0x30
    }
    free(raw);
    t->size = toc_end;
    if (!table_layout(t)) {
        free(t->buf);
        return 0;
    }
    return 1;
}

static void walk(int fd, uint64_t base, const char *name, int depth) {
    Table t;
    if (depth > MAX_DEPTH || !read_table(fd, base, &t)) {
        fprintf(stderr, "unreadable table: %s @%#llx\n", name, (unsigned long long)base);
        return;
    }
    int rec = column_of(&t, RECORD_COLUMN);
    for (uint32_t row = 0; row < t.rows; row++) {
        uint32_t size;
        const uint8_t *r = rec < 0 ? NULL : value_of(&t, row, (uint32_t)rec, &size);
        if (r && size >= 6) {
            uint16_t alg = u16(r + 4);
            if (g_count[alg]++ == 0) {
                snprintf(g_example[alg], sizeof g_example[alg], "%s @%#llx row %u key %#x",
                         name, (unsigned long long)base, row, u32(r));
            }
        }
        uint64_t offset, stored;
        uint8_t magic[4];
        if (!location_of(&t, row, &offset, &stored) || !stored || !offset) {
            continue;
        }
        if (pread(fd, magic, 4, base + offset) == 4 && memcmp(magic, "9FPR", 4) == 0) {
            walk(fd, base + offset, name, depth + 1);
        }
    }
    free(t.buf);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s ARCHIVE.rpf...\n", argv[0]);
        return 2;
    }
    for (int i = 1; i < argc; i++) {
        int fd = open(argv[i], O_RDONLY);
        if (fd < 0) {
            perror(argv[i]);
            continue;
        }
        walk(fd, 0, argv[i], 0);
        close(fd);
    }
    for (int alg = 0; alg < 65536; alg++) {
        if (g_count[alg]) {
            printf("algorithm %5d: %10llu members, first: %s\n", alg, (unsigned long long)g_count[alg], g_example[alg]);
        }
    }
    return 0;
}

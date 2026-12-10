// List stream ids of ADAT banks read in place from an archive.
// Usage: awcids ARCHIVE < "abs_offset size" lines
// Output: bank_offset<TAB>stream_id(29-bit)<TAB>codec<TAB>samples<TAB>rate<TAB>data_offset<TAB>data_size
#define _FILE_OFFSET_BITS 64
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_HEADER (16u << 20)
#define TAG_DATA 0x55
#define TAG_FORMAT 0x76
#define FORMAT_MIN_SIZE 32

static uint32_t rd32(const uint8_t *p) {
	uint32_t v;
	memcpy(&v, p, 4);
	return v;
}

static int list_bank(int fd, uint64_t bank, uint64_t bank_size, uint8_t *buf) {
	uint8_t head[16];
	if (pread(fd, head, 16, (off_t)bank) != 16 || memcmp(head, "ADAT", 4) != 0) {
		return -1;
	}
	uint32_t flags = rd32(head + 4), count = rd32(head + 8), header_size = rd32(head + 12);
	if (header_size > MAX_HEADER || header_size > bank_size || count > header_size / 4) {
		return -1;
	}
	if (pread(fd, buf, header_size, (off_t)bank) != (ssize_t)header_size) {
		return -1;
	}
	uint64_t pos = 16 + ((flags & 0x400000) ? 4 : 0);
	if (flags & 0x10000) {
		pos += (uint64_t)count * 2;
	}
	if (flags & 0x200000) {
		pos += ((uint64_t)count + 1) * 4;
	}
	uint64_t info = pos;
	pos += (uint64_t)count * 4;
	for (uint32_t i = 0; i < count; i++) {
		if (info + 4 * i + 4 > header_size) {
			return -1;
		}
		uint32_t word = rd32(buf + info + 4 * i);
		uint32_t id = word & 0x1FFFFFFF, tags = word >> 29;
		uint64_t data_off = 0, data_size = 0, fmt_off = 0, fmt_size = 0;
		for (uint32_t t = 0; t < tags; t++, pos += 8) {
			if (pos + 8 > header_size) {
				return -1;
			}
			uint64_t tag;
			memcpy(&tag, buf + pos, 8);
			uint32_t kind = (uint32_t)(tag >> 56);
			uint64_t size = (tag >> 28) & 0x0FFFFFFF, off = tag & 0x0FFFFFFF;
			if (kind == TAG_DATA) {
				data_off = off, data_size = size;
			} else if (kind == TAG_FORMAT) {
				fmt_off = off, fmt_size = size;
			}
		}
		uint8_t fmt[32] = {0};
		if (fmt_size >= FORMAT_MIN_SIZE && fmt_off + 32 <= bank_size) {
			if (pread(fd, fmt, 32, (off_t)(bank + fmt_off)) != 32) {
				memset(fmt, 0, sizeof(fmt));
			}
		}
		uint16_t rate;
		memcpy(&rate, fmt + 8, 2);
		printf("0x%llx\t%08x\t%02x\t%u\t%u\t0x%llx\t%llu\n", (unsigned long long)bank, id, fmt[28], rd32(fmt), rate,
		       (unsigned long long)data_off, (unsigned long long)data_size);
	}
	return 0;
}

int main(int argc, char **argv) {
	if (argc != 2) {
		fprintf(stderr, "usage: awcids ARCHIVE < offsets\n");
		return 2;
	}
	int fd = open(argv[1], O_RDONLY);
	if (fd < 0) {
		perror(argv[1]);
		return 1;
	}
	uint8_t *buf = malloc(MAX_HEADER);
	if (!buf) {
		return 1;
	}
	char line[256];
	int ok = 0, bad = 0;
	while (fgets(line, sizeof(line), stdin)) {
		unsigned long long off, size;
		if (sscanf(line, "%llx %llx", &off, &size) != 2) {
			continue;
		}
		if (list_bank(fd, off, size, buf) == 0) {
			ok++;
		} else {
			bad++;
			fprintf(stderr, "bad bank at 0x%llx\n", off);
		}
	}
	fprintf(stderr, "banks ok %d, bad %d\n", ok, bad);
	free(buf);
	close(fd);
	return 0;
}

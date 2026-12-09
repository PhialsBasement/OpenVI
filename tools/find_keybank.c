// Find RPF9 key packages in any blob (PE on disk or a /proc/pid/mem dump) by pattern alone.
//
// A key package is magic[4] + round_keys[240] + tables[4096] = 0x10F4 bytes. The signature is the
// tables: 4096 bytes that are 16 back-to-back 256-byte byte-permutations. A 256-byte window being a
// permutation is already a ~1-in-10^111 event in random data, so this is addressless, build- and
// layout-independent, and needs no PE headers. PE parsing is used only, best-effort, to label each
// package with the key-bank metadata (key id) when the blob happens to be the exe.
//
// usage: find_keybank <blob> [out_dir]   (out_dir gets pkg_NN.bin and manifest.tsv)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define PACKAGE_SIZE 0x10F4u
#define TABLES_OFFSET 0xF4u // magic[4] + round_keys[240]
#define TABLES 4096u
#define TABLE_STRIDE 256u
#define DESCRIPTOR 24u

static uint64_t rd64(const uint8_t *p) {
	uint64_t v;
	memcpy(&v, p, 8);
	return v;
}

static uint32_t rd32(const uint8_t *p) {
	uint32_t v;
	memcpy(&v, p, 4);
	return v;
}

// Is data[pos..pos+256) a permutation of 0..255? Uses a generation stamp to avoid clearing per call.
static int is_permutation(const uint8_t *data, size_t pos, uint16_t *seen, uint16_t generation) {
	for (uint32_t i = 0; i < TABLE_STRIDE; i++) {
		uint8_t b = data[pos + i];
		if (seen[b] == generation) {
			return 0;
		}
		seen[b] = generation;
	}
	return 1;
}

// A full 4096-byte tables block = 16 independent 256-byte permutations.
static int is_tables(const uint8_t *data, size_t pos, uint16_t *seen, uint16_t *generation) {
	for (uint32_t base = 0; base < TABLES; base += TABLE_STRIDE) {
		if (!is_permutation(data, pos + base, seen, ++(*generation))) {
			return 0;
		}
	}
	return 1;
}

// ---- optional PE enrichment: map a package's file offset to its key-bank metadata ----

struct pe {
	uint64_t image_base;
	uint32_t count;
	struct {
		uint32_t virtual_address, virtual_span, raw_pointer, raw_size;
	} sections[96];
	int valid;
};

static void parse_pe(struct pe *pe, const uint8_t *data, size_t size) {
	pe->valid = 0;
	if (size < 0x40 || data[0] != 'M' || data[1] != 'Z') {
		return;
	}
	uint32_t off = rd32(data + 0x3C);
	if ((uint64_t)off + 24 > size || memcmp(data + off, "PE\0\0", 4) != 0) {
		return;
	}
	uint32_t optional = off + 24;
	if (*(const uint16_t *)(data + optional) != 0x20B) {
		return;
	}
	pe->image_base = rd64(data + optional + 24);
	uint16_t sections = *(const uint16_t *)(data + off + 6);
	uint16_t optional_size = *(const uint16_t *)(data + off + 20);
	uint32_t table = off + 24 + optional_size;
	if (sections > 96 || (uint64_t)table + 40 * sections > size) {
		return;
	}
	pe->count = sections;
	for (uint16_t i = 0; i < sections; i++) {
		const uint8_t *e = data + table + 40 * i;
		uint32_t vsize = rd32(e + 8), rsize = rd32(e + 16);
		pe->sections[i].virtual_address = rd32(e + 12);
		pe->sections[i].virtual_span = vsize > rsize ? vsize : rsize;
		pe->sections[i].raw_pointer = rd32(e + 20);
		pe->sections[i].raw_size = rsize;
	}
	pe->valid = 1;
}

static int64_t va_of_offset(const struct pe *pe, size_t file_offset) {
	for (uint32_t i = 0; i < pe->count; i++) {
		uint32_t rp = pe->sections[i].raw_pointer, rs = pe->sections[i].raw_size;
		if (file_offset >= rp && file_offset < (uint64_t)rp + rs) {
			return (int64_t)(pe->image_base + pe->sections[i].virtual_address + (file_offset - rp));
		}
	}
	return -1;
}

// Find a descriptor {metadata, package_va==va, size==0x10F4} and return its metadata, or 0.
static uint64_t metadata_for(const uint8_t *data, size_t size, const struct pe *pe, size_t package_offset) {
	if (!pe->valid) {
		return 0;
	}
	int64_t va = va_of_offset(pe, package_offset);
	if (va < 0) {
		return 0;
	}
	uint64_t needle = (uint64_t)va;
	const uint8_t *hit = data;
	size_t remaining = size;
	while ((hit = memmem(hit, remaining, &needle, 8)) != NULL) {
		size_t at = hit - data;
		if (at >= 8 && at + 16 <= size && rd64(data + at + 8) == PACKAGE_SIZE) {
			return rd64(data + at - 8);
		}
		hit += 1;
		remaining = size - (hit - data);
	}
	return 0;
}

int main(int argc, char **argv) {
	if (argc < 2 || argc > 3) {
		fprintf(stderr, "usage: %s <blob> [out_dir]\n", argv[0]);
		return 2;
	}
	int fd = open(argv[1], O_RDONLY);
	struct stat st;
	if (fd < 0 || fstat(fd, &st) < 0) {
		perror(argv[1]);
		return 1;
	}
	size_t size = st.st_size;
	const uint8_t *data = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (data == MAP_FAILED) {
		perror("mmap");
		return 1;
	}
	madvise((void *)data, size, MADV_SEQUENTIAL);

	struct pe pe = {0};
	parse_pe(&pe, data, size);

	uint16_t *seen = calloc(256, sizeof(*seen));
	uint16_t generation = 0;
	uint32_t found = 0;
	FILE *manifest = NULL;
	if (argc == 3) {
		char path[4096];
		if (mkdir(argv[2], 0755) != 0 && errno != EEXIST) {
			perror(argv[2]);
			return 1;
		}
		snprintf(path, sizeof(path), "%s/manifest.tsv", argv[2]);
		manifest = fopen(path, "w");
		if (!manifest) {
			perror(path);
			return 1;
		}
		// metadata = key_id << 32 | flags from the exe's key bank; 0 for packages outside it.
		fprintf(manifest, "index\tfile_offset\tva\tmagic\tmetadata\n");
	}
	if (size >= TABLES) {
		for (size_t pos = 0; pos + TABLES <= size;) {
			// Cheap gate: the first 256-byte block must be a permutation before the full check.
			if (!is_permutation(data, pos, seen, ++generation) || !is_tables(data, pos, seen, &generation)) {
				pos++;
				continue;
			}
			if (pos < TABLES_OFFSET || pos - TABLES_OFFSET + PACKAGE_SIZE > size) {
				pos++;
				continue;
			}
			size_t package = pos - TABLES_OFFSET;
			uint64_t metadata = metadata_for(data, size, &pe, package);
			printf("[%2u] package @ file %#zx  magic %02x%02x%02x%02x  metadata %#018lx\n", found, package,
			       data[package], data[package + 1], data[package + 2], data[package + 3], metadata);
			if (argc == 3) {
				char path[4096];
				snprintf(path, sizeof(path), "%s/pkg_%02u.bin", argv[2], found);
				FILE *f = fopen(path, "wb");
				if (!f) {
					perror(path);
					return 1;
				}
				fwrite(data + package, 1, PACKAGE_SIZE, f);
				fclose(f);
				int64_t va = pe.valid ? va_of_offset(&pe, package) : -1;
				fprintf(manifest, "%u\t%#zx\t%#llx\t%02x%02x%02x%02x\t%#018llx\n", found, package,
				        (unsigned long long)(va < 0 ? 0 : va), data[package], data[package + 1],
				        data[package + 2], data[package + 3], (unsigned long long)metadata);
			}
			found++;
			pos = package + PACKAGE_SIZE; // skip past this package; packages do not overlap
		}
	}
	free(seen);
	if (manifest) {
		fclose(manifest);
	}
	if (found == 0) {
		fprintf(stderr, "no key packages found\n");
		return 1;
	}
	printf("found %u key packages\n", found);
	if (argc == 3) {
		printf("wrote %u packages to %s\n", found, argv[2]);
	}
	return 0;
}

// Decode every script resource in a directory with a vm.cfg and report desynchronisation.
// This checks instruction boundaries only; it does not interpret script semantics.
// usage: vmcheck <vm.cfg> <script_directory>
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vmcfg.h"

struct result {
	uint64_t instructions, scripts, failures;
};

static int check_script(const char *path, const struct vm_cfg *cfg, struct result *r) {
	FILE *f = fopen(path, "rb");
	if (!f) {
		perror(path);
		return -1;
	}
	fseek(f, 0, SEEK_END);
	long size = ftell(f);
	fseek(f, 0, SEEK_SET);
	uint8_t *d = malloc((size_t)size);
	if (size < 0 || !d || fread(d, 1, (size_t)size, f) != (size_t)size) {
		fclose(f);
		free(d);
		return -1;
	}
	fclose(f);
	if (size < 0x100 || *(uint32_t *)(d + 0x18) != cfg->script_type ||
	    memcmp(d + 0x1C, cfg->script_magic, 8)) {
		fprintf(stderr, "%s: not a matching script resource\n", path);
		free(d);
		return -1;
	}
	uint64_t code_off = *(uint64_t *)(d + 0xE8) - 0x50000000ull;
	uint32_t code_size = *(uint32_t *)(d + 0xF8);
	if (code_off + code_size > (uint64_t)size) {
		fprintf(stderr, "%s: code block out of range\n", path);
		free(d);
		return -1;
	}
	r->scripts++;
	size_t pos = 0;
	while (pos + 2 <= code_size) {
		uint16_t word = d[code_off + pos] | d[code_off + pos + 1] << 8;
		int idx = vm_index(cfg, word);
		if (idx >= (int)cfg->cases || cfg->lens[idx] < 0) {
			printf("%s: invalid opcode word %04x at 0x%zx (index %d)\n", path, word, pos, idx);
			r->failures++;
			break;
		}
		int n = cfg->lens[idx];
		if (pos + 2 + (size_t)n > code_size) {
			printf("%s: truncated instruction at 0x%zx (opcode %d, %d operands)\n", path, pos, idx, n);
			r->failures++;
			break;
		}
		r->instructions++;
		pos += 2 + (size_t)n;
	}
	if (pos != code_size && r->failures == 0) {
		printf("%s: code size 0x%x not covered (ended at 0x%zx)\n", path, code_size, pos);
		r->failures++;
	}
	free(d);
	return 0;
}

int main(int argc, char **argv) {
	if (argc != 3) {
		fprintf(stderr, "usage: %s <vm.cfg> <script_directory>\n", argv[0]);
		return 2;
	}
	struct vm_cfg cfg;
	if (vm_cfg_load(argv[1], &cfg) != 0) {
		return 1;
	}
	DIR *dir = opendir(argv[2]);
	if (!dir) {
		perror(argv[2]);
		return 1;
	}
	struct result r = {0};
	struct dirent *entry;
	while ((entry = readdir(dir))) {
		const char *dot = strrchr(entry->d_name, '.');
		if (!dot || strcmp(dot, ".bin")) {
			continue;
		}
		char path[4096];
		if (snprintf(path, sizeof(path), "%s/%s", argv[2], entry->d_name) >= (int)sizeof(path)) {
			continue;
		}
		check_script(path, &cfg, &r);
	}
	closedir(dir);
	printf("%s: %llu scripts, %llu instructions, %llu failures\n", argv[1],
	       (unsigned long long)r.scripts, (unsigned long long)r.instructions,
	       (unsigned long long)r.failures);
	return r.failures ? 1 : 0;
}

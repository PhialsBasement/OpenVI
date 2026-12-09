// Script VM build parameters, loaded from the vm.cfg that vmfind writes.
//
// Format: one "key value" pair per line; "len <index> <operand_bytes>" once per opcode.
// Unknown keys are ignored (vmfind also writes informational addresses).
#ifndef VMCFG_H
#define VMCFG_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VM_MAX_CASES 1024
// The VM decodes operands into a 16-byte buffer: two 8-byte halves, each with its own key.
#define VM_MAX_OPERAND 16

struct vm_cfg {
	uint32_t scramble;
	uint32_t cases;
	uint32_t mul;
	uint8_t key[VM_MAX_OPERAND];
	uint32_t script_type;
	uint8_t script_magic[8];
	int native_opcode;
	int lens[VM_MAX_CASES];
};

static inline int vm_parse_hex(const char *s, uint8_t *out, size_t n) {
	if (strlen(s) != n * 2) {
		return -1;
	}
	for (size_t i = 0; i < n; i++) {
		unsigned v;
		if (sscanf(s + 2 * i, "%2x", &v) != 1) {
			return -1;
		}
		out[i] = (uint8_t)v;
	}
	return 0;
}

static inline int vm_cfg_line(struct vm_cfg *c, const char *key, const char *val, const char *rest) {
	if (!strcmp(key, "scramble")) {
		c->scramble = (uint32_t)strtoul(val, NULL, 0);
	} else if (!strcmp(key, "cases")) {
		c->cases = (uint32_t)strtoul(val, NULL, 0);
	} else if (!strcmp(key, "mul")) {
		c->mul = (uint32_t)strtoul(val, NULL, 0);
	} else if (!strcmp(key, "key")) {
		return vm_parse_hex(val, c->key, VM_MAX_OPERAND);
	} else if (!strcmp(key, "script_type")) {
		c->script_type = (uint32_t)strtoul(val, NULL, 0);
	} else if (!strcmp(key, "script_magic")) {
		return vm_parse_hex(val, c->script_magic, 8);
	} else if (!strcmp(key, "native_opcode")) {
		c->native_opcode = (int)strtol(val, NULL, 0);
	} else if (!strcmp(key, "len")) {
		long idx = strtol(val, NULL, 0), n = strtol(rest, NULL, 0);
		if (idx < 0 || idx >= VM_MAX_CASES || n < -1 || n > VM_MAX_OPERAND) {
			return -1;
		}
		c->lens[idx] = (int)n;
	}
	return 0;
}

// Returns 0 on success; prints the problem and returns -1 otherwise.
static inline int vm_cfg_load(const char *path, struct vm_cfg *c) {
	memset(c, 0, sizeof(*c));
	c->native_opcode = -1;
	for (int i = 0; i < VM_MAX_CASES; i++) {
		c->lens[i] = -1;
	}
	FILE *f = fopen(path, "r");
	if (!f) {
		perror(path);
		return -1;
	}
	char line[256], key[64], val[96], rest[96];
	int lineno = 0, bad = 0;
	while (fgets(line, sizeof(line), f)) {
		lineno++;
		rest[0] = 0;
		if (line[0] == '#' || sscanf(line, "%63s %95s %95s", key, val, rest) < 2) {
			continue;
		}
		if (vm_cfg_line(c, key, val, rest) != 0) {
			fprintf(stderr, "%s:%d: bad value for %s\n", path, lineno, key);
			bad = 1;
		}
	}
	fclose(f);
	if (!bad && (c->scramble == 0 || c->mul == 0 || c->cases == 0 || c->cases > VM_MAX_CASES)) {
		fprintf(stderr, "%s: missing scramble, mul or cases\n", path);
		bad = 1;
	}
	return bad ? -1 : 0;
}

static inline int vm_index(const struct vm_cfg *c, uint16_t word) {
	return (int)((word * c->scramble) & 0xFFFF);
}

static inline uint8_t vm_decode_byte(const struct vm_cfg *c, uint8_t b, int i) {
	return (uint8_t)(((b ^ c->key[i]) * c->mul) & 0xFF);
}

#endif

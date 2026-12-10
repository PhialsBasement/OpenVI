// Decode AWC Opus streams, read in place from an archive, to 16 kHz mono WAV.
// Usage: awc2wav ARCHIVE < "out.wav bank_offset data_offset data_size" lines
// Opus data is 2048-byte blocks of [u16 length][packet], zero padded.
#define _FILE_OFFSET_BITS 64
#include <fcntl.h>
#include <opus/opus.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define BLOCK_SIZE 2048
#define OUT_RATE 16000
#define MAX_FRAME_SAMPLES (OUT_RATE * 120 / 1000) // longest Opus frame, 120 ms
#define MAX_STREAM_BYTES (64u << 20)

static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }

static int write_wav(const char *path, const int16_t *pcm, size_t samples) {
	FILE *f = fopen(path, "wb");
	if (!f) {
		return -1;
	}
	uint8_t h[44];
	uint32_t bytes = (uint32_t)(samples * 2);
	memcpy(h, "RIFF", 4), put32(h + 4, 36 + bytes), memcpy(h + 8, "WAVEfmt ", 8);
	put32(h + 16, 16), put16(h + 20, 1), put16(h + 22, 1), put32(h + 24, OUT_RATE);
	put32(h + 28, OUT_RATE * 2), put16(h + 32, 2), put16(h + 34, 16);
	memcpy(h + 36, "data", 4), put32(h + 40, bytes);
	int ok = fwrite(h, 1, 44, f) == 44 && fwrite(pcm, 2, samples, f) == samples;
	return (fclose(f) == 0 && ok) ? 0 : -1;
}

// Decode all packets of one stream into pcm; returns samples or -1.
static long decode_stream(const uint8_t *data, size_t size, int16_t *pcm, size_t cap) {
	int err;
	OpusDecoder *dec = opus_decoder_create(OUT_RATE, 1, &err);
	if (err != OPUS_OK) {
		return -1;
	}
	size_t total = 0;
	for (size_t block = 0; block < size; block += BLOCK_SIZE) {
		size_t end = block + BLOCK_SIZE < size ? block + BLOCK_SIZE : size;
		size_t pos = block;
		while (pos + 2 <= end && total + MAX_FRAME_SAMPLES <= cap) {
			uint16_t len;
			memcpy(&len, data + pos, 2);
			if (len == 0 || pos + 2 + len > end) {
				break;
			}
			int n = opus_decode(dec, data + pos + 2, len, pcm + total, MAX_FRAME_SAMPLES, 0);
			if (n > 0) {
				total += (size_t)n;
			}
			pos += 2 + len;
		}
	}
	opus_decoder_destroy(dec);
	return (long)total;
}

int main(int argc, char **argv) {
	if (argc != 2) {
		fprintf(stderr, "usage: awc2wav ARCHIVE < jobs\n");
		return 2;
	}
	int fd = open(argv[1], O_RDONLY);
	if (fd < 0) {
		perror(argv[1]);
		return 1;
	}
	size_t pcm_cap = (size_t)OUT_RATE * 600; // ten minutes
	uint8_t *data = malloc(MAX_STREAM_BYTES);
	int16_t *pcm = malloc(pcm_cap * sizeof(*pcm));
	if (!data || !pcm) {
		return 1;
	}
	char line[1024], out[900];
	int ok = 0, bad = 0;
	while (fgets(line, sizeof(line), stdin)) {
		unsigned long long bank, off, size;
		if (sscanf(line, "%899s %llx %llx %llu", out, &bank, &off, &size) != 4) {
			continue;
		}
		long samples = -1;
		if (size > 0 && size <= MAX_STREAM_BYTES && pread(fd, data, size, (off_t)(bank + off)) == (ssize_t)size) {
			samples = decode_stream(data, size, pcm, pcm_cap);
		}
		if (samples <= 0 || write_wav(out, pcm, (size_t)samples) != 0) {
			bad++;
			fprintf(stderr, "failed: %s\n", out);
			continue;
		}
		ok++;
	}
	fprintf(stderr, "decoded %d, failed %d\n", ok, bad);
	free(data);
	free(pcm);
	close(fd);
	return 0;
}

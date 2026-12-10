// scrdec: decompile GTA VI script programs to C-like source.
//
// usage: scrdec [options] <vm.cfg> <script_dir> <out_dir>
//   -n script_names.tsv   -c natives_catalog.tsv   -m natives.md
//   -e engine_methods.tsv -t engine_types.tsv
//   -H hashnames.tsv (hex hash, name)   -w words.txt (one name per line, joaat-hashed)
//   -T text.tsv (text table dump: file, index, label hash, label, text; shown as "text" comments)
//   -X script_context.tsv (script offset, hash, context from the script data; tools/script_context.py)
//   -s 0xOFFSET (only this script)      -k (check stack balance only, no output)
//   -v (with -k: list functions whose stack does not balance)
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "scrdec.h"

#define MAX_SOURCES 16

typedef struct {
	const char *cfg, *dir, *out;
	const char *script_names, *catalog, *natives_md, *engine, *engine_types, *context;
	const char *hash_tsv[MAX_SOURCES], *words[MAX_SOURCES], *text[MAX_SOURCES];
	int nhash, nwords, ntext;
	uint32_t only;
	int check_only, verbose;
} Options;

static int parse_args(int argc, char **argv, Options *o) {
	memset(o, 0, sizeof(*o));
	int pos = 0;
	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];
		const char *v = i + 1 < argc ? argv[i + 1] : NULL;
		if (a[0] != '-') {
			if (pos == 0) o->cfg = a;
			else if (pos == 1) o->dir = a;
			else if (pos == 2) o->out = a;
			pos++;
			continue;
		}
		if (!strcmp(a, "-k") || !strcmp(a, "-v")) {
			o->check_only |= a[1] == 'k';
			o->verbose |= a[1] == 'v';
			continue;
		}
		if (!v) {
			return -1;
		}
		i++;
		switch (a[1]) {
		case 'n': o->script_names = v; break;
		case 'c': o->catalog = v; break;
		case 'm': o->natives_md = v; break;
		case 'e': o->engine = v; break;
		case 't': o->engine_types = v; break;
		case 's': o->only = (uint32_t)strtoul(v, NULL, 16); break;
		case 'H': if (o->nhash < MAX_SOURCES) o->hash_tsv[o->nhash++] = v; break;
		case 'w': if (o->nwords < MAX_SOURCES) o->words[o->nwords++] = v; break;
		case 'T': if (o->ntext < MAX_SOURCES) o->text[o->ntext++] = v; break;
		case 'X': o->context = v; break;
		default: return -1;
		}
	}
	return o->cfg && o->dir && (o->out || o->check_only) ? 0 : -1;
}

static void load_names(const Options *o) {
	if (o->script_names) {
		names_load_script_names(o->script_names);
	}
	for (int i = 0; i < o->nwords; i++) {
		names_load_words(o->words[i]);
	}
	for (int i = 0; i < o->nhash; i++) {
		names_load_hash_tsv(o->hash_tsv[i]);
	}
	for (int i = 0; i < o->ntext; i++) {
		names_load_text_tsv(o->text[i]);
	}
	if (o->context) {
		names_load_script_context(o->context); // last: it embeds the names loaded above
	}
	if (o->natives_md) {
		names_load_natives_md(o->natives_md);
	}
	if (o->catalog) {
		names_load_natives_catalog(o->catalog);
	}
	if (o->engine) {
		names_load_engine_methods(o->engine);
	}
	if (o->engine_types) {
		names_load_engine_types(o->engine_types);
	}
}

static void name_programs(void) {
	for (int i = 0; i < g_nprogs; i++) {
		Program *p = &g_progs[i];
		const char *n = script_name_for(p->file_off, p->name_status, sizeof(p->name_status));
		snprintf(p->name, sizeof(p->name), "%s", n);
		if (strcmp(n, "-")) {
			snprintf(p->ident, sizeof(p->ident), "%s", n);
		} else {
			snprintf(p->ident, sizeof(p->ident), "s%x", p->file_off);
		}
	}
}

static void check_program(int prog, DecStats *st, int verbose) {
	Insn *ins;
	int nins = decode_all(&g_progs[prog], &ins);
	if (nins < 0) {
		fprintf(stderr, "%s: decode error\n", g_progs[prog].ident);
		return;
	}
	int *starts;
	int nf = func_split(prog, ins, nins, &starts);
	st->insns_total += nins;
	for (int k = 0; k < nf; k++) {
		int end = k + 1 < nf ? starts[k + 1] : nins;
		Func f;
		func_build(prog, ins + starts[k], end - starts[k], &f);
		func_effects(&f);
		int unk = 0;
		for (int i = 0; i < f.nins; i++) {
			unk += f.eff[i].kind != EFF_KNOWN;
		}
		if (unk) {
			func_resolve_unknowns(&f);
		}
		int bad = func_heights(&f);
		st->funcs++;
		st->funcs_unbalanced += bad > 0;
		st->merge_conflicts += f.merge_conflicts;
		st->exit_violations += f.exit_violations;
		st->underflows += f.underflows;
		for (int i = 0; i < f.nins; i++) {
			st->unknown_effects += f.eff[i].kind != EFF_KNOWN;
		}
		if (bad && verbose) {
			fprintf(stderr, "%s func_%05x: merge %d exit %d underflow %d\n", g_progs[prog].ident, f.ins[0].pos,
			        f.merge_conflicts, f.exit_violations, f.underflows);
		}
		func_free(&f);
	}
	free(starts);
	free(ins);
}

static const struct {
	uint32_t off;
	const char *what;
} FINALE[] = {
	{0x7fe000, "finale: billionairepenthouse"},
	{0x76e000, "finale: billionairefinale"},
	{0x1314000, "finale: finalecredits"},
	{0x1312000, "finale: finalecontinue"},
};

static const char *finale_note(uint32_t off) {
	for (size_t i = 0; i < sizeof(FINALE) / sizeof(FINALE[0]); i++) {
		if (FINALE[i].off == off) {
			return FINALE[i].what;
		}
	}
	return "";
}

static int looks_like_mission(const ScriptInfo *in) {
	return in->mission_class || (in->stage_calls > 0 && in->cutscene_requests > 0);
}

// Resolved names that look like cutscenes, scenes or missions.
static int scene_like(const char *n) {
	static const char *PATTERNS[] = {"mcs", "_int", "_ext", "cutscene", "cs_", "scripted@", "@story", "mission",
	                                 "outro", "intro", "_p1", "_p2", "_p3", "finale", "credits"};
	for (size_t i = 0; i < sizeof(PATTERNS) / sizeof(PATTERNS[0]); i++) {
		if (strstr(n, PATTERNS[i])) {
			return 1;
		}
	}
	return 0;
}

static void index_row(FILE *idx, int prog, const ScriptInfo *in, const DecStats *st) {
	const Program *p = &g_progs[prog];
	/* a name checked against the archive index's Murmur3 hash is exact, whatever found it first */
	int guess = !strstr(p->name_status, "proven") &&
	            (strstr(p->name_status, "combo") || strstr(p->name_status, "contradicted"));
	fprintf(idx, "| 0x%x | %s%s | %zu | %d | %ld | %s | %s%d stage calls, %d cutscene requests, %d end calls%s%s | ",
	        p->file_off, p->name, guess ? " (guess)" : "", p->size, in->nfuncs, st->insns_total,
	        looks_like_mission(in) ? "**yes**" : "no", in->mission_class ? "mission class; " : "", in->stage_calls,
	        in->cutscene_requests, in->end_calls, *finale_note(p->file_off) ? "; " : "", finale_note(p->file_off));
	int shown = 0;
	for (int i = 0; i < in->nnames; i++) {
		const char *n = hash_name(in->names[i]);
		if (n && scene_like(n)) {
			fprintf(idx, "%s%s", shown++ ? ", " : "", n);
		}
	}
	for (int i = 0; i < in->nhashes; i++) {
		const char *n = hash_name(in->hashes[i]);
		if (!n) {
			fprintf(idx, "%s0x%08x", shown++ ? ", " : "", in->hashes[i]);
		}
	}
	fputs(" |\n", idx);
}

static void add_stats(DecStats *total, const DecStats *s) {
	total->insns_total += s->insns_total;
	total->insns_lifted += s->insns_lifted;
	total->insns_raw += s->insns_raw;
	total->funcs += s->funcs;
	total->funcs_unbalanced += s->funcs_unbalanced;
	total->merge_conflicts += s->merge_conflicts;
	total->exit_violations += s->exit_violations;
	total->underflows += s->underflows;
	total->gotos += s->gotos;
	total->unknown_effects += s->unknown_effects;
}

static void write_index(const char *path, FILE *rows, const DecStats *t, int scripts, int missions,
                        const char *mission_names) {
	FILE *f = fopen(path, "w");
	if (!f) {
		perror(path);
		return;
	}
	fprintf(f, "# story000_script decompilation index\n\n"
	           "Generated by `tools/scrdec` (see README.md). Names marked (guess) are unverified entries of "
	           "script_names.tsv.\n\n"
	           "- scripts: %d; functions: %ld; instructions: %ld (lifted %ld, raw %ld)\n"
	           "- stack balance: %ld unbalanced functions; %ld merge conflicts, %ld exit violations, %ld "
	           "underflows\n"
	           "- gotos: %ld; effects left unresolved: %ld\n"
	           "- looks like a mission: %d scripts (own class derived from the mission base class of 0x35b000, "
	           "or go-to-stage calls plus cutscene requests): %s\n\n",
	        scripts, t->funcs, t->insns_total, t->insns_lifted, t->insns_raw, t->funcs_unbalanced, t->merge_conflicts,
	        t->exit_violations, t->underflows, t->gotos, t->unknown_effects, missions, mission_names);
	rewind(rows);
	char buf[8192];
	size_t n;
	while ((n = fread(buf, 1, sizeof(buf), rows)) > 0) {
		fwrite(buf, 1, n, f);
	}
	fclose(f);
}

static int run_decompile(const Options *o) {
	mkdir(o->out, 0755);
	char path[1024];
	FILE *idx = tmpfile();
	snprintf(path, sizeof(path), "%s/%s", o->out, o->only ? "STATS_partial.tsv" : "STATS.tsv");
	FILE *stats = fopen(path, "w");
	if (!idx || !stats) {
		perror(path);
		return 1;
	}
	fputs("| offset | name | size | functions | instructions | mission? | evidence | cutscene/mission-looking names "
	      "(resolved; unresolved request hashes in hex) |\n"
	      "|---|---|---|---|---|---|---|---|\n", idx);
	fputs("script\tname\tinstructions\tlifted\traw\tfunctions\tunbalanced_functions\tmerge_conflicts\t"
	      "exit_violations\tunderflows\tgotos\tunknown_effects\n", stats);
	DecStats total = {0};
	int missions = 0, scripts = 0;
	size_t names_len = 0;
	char *mission_names = calloc(1, 1);
	for (int p = 0; p < g_nprogs; p++) {
		if (o->only && g_progs[p].file_off != o->only) {
			continue;
		}
		snprintf(path, sizeof(path), "%s/0x%x_%s.c", o->out, g_progs[p].file_off, g_progs[p].ident);
		FILE *out = fopen(path, "w");
		if (!out) {
			perror(path);
			continue;
		}
		DecStats st = {0};
		ScriptInfo info;
		names_set_script(g_progs[p].file_off);
		decompile_program(p, out, &st, &info);
		fclose(out);
		index_row(idx, p, &info, &st);
		fprintf(stats, "0x%x\t%s\t%ld\t%ld\t%ld\t%ld\t%ld\t%ld\t%ld\t%ld\t%ld\t%ld\n", g_progs[p].file_off,
		        g_progs[p].ident, st.insns_total, st.insns_lifted, st.insns_raw, st.funcs, st.funcs_unbalanced,
		        st.merge_conflicts, st.exit_violations, st.underflows, st.gotos, st.unknown_effects);
		add_stats(&total, &st);
		if (looks_like_mission(&info)) {
			const char *n = strcmp(g_progs[p].name, "-") ? g_progs[p].name : g_progs[p].ident;
			mission_names = realloc(mission_names, names_len + strlen(n) + 3);
			names_len += (size_t)sprintf(mission_names + names_len, "%s%s", missions ? ", " : "", n);
			missions++;
		}
		scripts++;
	}
	fclose(stats);
	snprintf(path, sizeof(path), "%s/%s", o->out, o->only ? "INDEX_partial.md" : "INDEX.md");
	write_index(path, idx, &total, scripts, missions, mission_names);
	fclose(idx);
	free(mission_names);
	printf("scripts %d (missions %d): instructions %ld = lifted %ld + raw %ld; functions %ld; unbalanced "
	       "functions %ld; merge conflicts %ld; exit violations %ld; underflows %ld; gotos %ld; unknown effects %ld\n",
	       scripts, missions, total.insns_total, total.insns_lifted, total.insns_raw, total.funcs,
	       total.funcs_unbalanced, total.merge_conflicts, total.exit_violations, total.underflows, total.gotos,
	       total.unknown_effects);
	return 0;
}

int main(int argc, char **argv) {
	Options o;
	if (parse_args(argc, argv, &o) != 0) {
		fprintf(stderr, "usage: %s [options] <vm.cfg> <script_dir> <out_dir>\n", argv[0]);
		return 2;
	}
	if (vm_cfg_load(o.cfg, &g_cfg) != 0) {
		return 1;
	}
	if (prog_load_all(o.dir) <= 0) {
		fprintf(stderr, "no scripts loaded from %s\n", o.dir);
		return 1;
	}
	load_names(&o);
	name_programs();
	collect_function_starts();
	tidy_find_setters();
	resolve_interface_returns();
	effect_resolve_votes();
	infer_all(o.only);
	if (!o.check_only) {
		return run_decompile(&o);
	}
	DecStats st = {0};
	for (int p = 0; p < g_nprogs; p++) {
		if (!o.only || g_progs[p].file_off == o.only) {
			check_program(p, &st, o.verbose);
		}
	}
	printf("instructions %ld, functions %ld, unbalanced functions %ld, merge conflicts %ld, "
	       "exit violations %ld, underflows %ld, unknown effects left %ld\n",
	       st.insns_total, st.funcs, st.funcs_unbalanced, st.merge_conflicts, st.exit_violations, st.underflows,
	       st.unknown_effects);
	return 0;
}

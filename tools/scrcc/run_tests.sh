#!/bin/sh
# Compiles every tests/*.scr for Xbox, assembles it with scrasm, and checks it:
# vmcheck (every instruction decodes) and scrdec -k (every function balances its stack).
# Usage: run_tests.sh <bin dir with scrasm, vmcheck, scrdec> <work dir>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
bin=$1
work=$2
archive=${RPF9_SCRIPT_ARCHIVE:?set RPF9_SCRIPT_ARCHIVE to the decrypted story000_script folder}
cfg=${RPF9_VM_CFG:?set RPF9_VM_CFG to the VM config written by vmfind}
fail=0
# the libraries' own files go next to each test, so scrdec checks calls into them
libs=$(python3 -I - "$archive" "$here/libraries.tsv" <<'PY'
import os, struct, sys
want = {int(l.split()[0], 16) for l in open(sys.argv[2]) if not l.startswith("#") and l.strip()}
for f in sorted(os.listdir(sys.argv[1])):
    if f.endswith(".bin"):
        with open(os.path.join(sys.argv[1], f), "rb") as fh:
            head = fh.read(0x14)
        if len(head) == 0x14 and struct.unpack_from("<I", head, 0x10)[0] in want:
            print(f)
PY
)
for src in "$here"/tests/*.scr; do
	name=$(basename "$src" .scr)
	dir=$work/$name
	rm -rf "$dir" && mkdir -p "$dir/in" "$dir/out"
	# with the libraries, checking only our script (-s)
	for f in $libs; do cp "$archive/$f" "$dir/in/"; done
	python3 "$here/scrcc.py" --bin "$bin" "$src" "$dir/$name.sasm"
	"$bin/scrasm" "$cfg" "$dir/$name.sasm" "$dir/in/0x9990000.bin"
	python3 "$here/check_pair_ends.py" "$dir/in/0x9990000.bin" || fail=1
	python3 "$here/check_static_refs.py" "$dir/in/0x9990000.bin" "$archive" || fail=1
	check=$("$bin/vmcheck" "$cfg" "$dir/in" | tail -1)
	stack=$("$bin/scrdec" -k -s 0x9990000 "$cfg" "$dir/in" "$dir/out" 2>&1 | tail -1)
	echo "$name: $check | $stack"
	case "$check" in *" 0 failures"*) ;; *) fail=1 ;; esac
	case "$stack" in *"unbalanced functions 0,"*"underflows 0,"*) ;; *) fail=1 ;; esac
done
if [ "$fail" -ne 0 ]; then
	echo "FAILED"
	exit 1
fi
echo "all passed"

#!/bin/bash
# Build and run the elections of the artifact, one codebase at a time.
#
#   ./run-all.sh [VOTERS] [DIRECTORY ...]
#
# VOTERS defaults to 64 (the paper's tables use 1000); with no DIRECTORY, every
# codebase runs. Logs go to $RESULTS (default /results, or ./results outside
# the container): DIR-VOTERS.build.log, DIR-VOTERS.log, and summary.txt.
#
# Environment:
#   AVX2_ONLY=1      cap the code at AVX2, as in the paper (default; 0 lifts it)
#   CPU=N            pin each election to core N with taskset
#   EVMLR_BALLOT_CACHE=FILE   blm25-evmlr writes its cast ballots to FILE on
#                    the first run and reads them back afterwards, skipping
#                    casting (about 15 s a ballot); its board still verifies
#                    every ballot.
#
# Memory: at 1000 voters abgs23-complete needs about 10 GB, blm25-evmlr about
# 7 GB and hss24-ntru about 6 GB; at 64 voters every codebase fits in 8 GB.

set -u
cd "$(dirname "$0")"
ROOT=$PWD
N=${1:-64}; shift || true
ALL="abgst21-ctrsa21 abgs23-complete abgs23-updated hss24-ntru blm25-evmlr fpsw25-one-decryptor fpsw25-four-trustees aih26-t-evolve"
JOBS=${*:-$ALL}
RESULTS=${RESULTS:-$([ -d /results ] && echo /results || echo "$ROOT/results")}
mkdir -p "$RESULTS"

if [ "${AVX2_ONLY:-1}" = 1 ]; then
	# HEXL, glibc and OpenSSL choose AVX-512 at run time: switch it off too.
	export HEXL_DISABLE_AVX512DQ=1
	export GLIBC_TUNABLES=glibc.cpu.hwcaps=-AVX512F,-AVX512VL,-AVX512BW,-AVX512DQ,-AVX512CD
	export OPENSSL_ia32cap=:~0x10000
fi
ulimit -s unlimited 2> /dev/null
PIN=${CPU:+taskset -c $CPU}
TIME=$(command -v /usr/bin/time > /dev/null && echo "/usr/bin/time -v")

echo "voters $N, AVX2_ONLY=${AVX2_ONLY:-1}, results in $RESULTS" | tee "$RESULTS/summary.txt"

# LaZer first, once: the codebases link ../lazer/liblazer.a.
if [ ! -f lazer/liblazer.a ]; then
	echo "building LaZer..."
	(cd lazer && make liblazer.a) > "$RESULTS/lazer.build.log" 2>&1 \
		|| { echo "LaZer build FAILED (see $RESULTS/lazer.build.log)" | tee -a "$RESULTS/summary.txt"; exit 1; }
fi
# HEXL clones cpu_features from GitHub and folds it into libhexl.a. Offline (as
# in the container), it uses the system's cpu_features instead, which then has
# to be folded in here, since the codebases link libhexl.a alone.
HEXL=lazer/third_party/hexl-development/build/hexl/lib64/libhexl.a
CPUF=$(ls /usr/lib/x86_64-linux-gnu/libcpu_features.a /usr/local/lib/libcpu_features.a 2> /dev/null | head -1)
if [ -n "$CPUF" ] && ! nm "$HEXL" 2> /dev/null | grep -q ' T GetX86Info'; then
	tmp=$(mktemp -d)
	(cd "$tmp" && ar x "$CPUF") && ar rs "$HEXL" "$tmp"/*.o
	rm -rf "${tmp:?}"
fi

status=0
for d in $JOBS; do
	K4="-DMSGS=$N -DNCAND=8 -DMIXERS=4 -DPARTIES=4"
	W=$ROOT/$d; RUN=""
	case $d in
	abgst21-ctrsa21) B="make clean; make CONFIG=\"-DMSGS=$N -DNCAND=8 -DMIXERS=1 -DPARTIES=1\" voting"; RUN=./voting;;
	abgs23-complete) B="make clean; make CONFIG=\"$K4\" voting"; RUN=./voting;;
	abgs23-updated)  B="make clean; make CONFIG=\"-DMSGS=$N -DNCAND=8\" improved"; RUN=./improved;;
	hss24-ntru)      B="make clean; make CONFIG=\"$K4\" ntru_voting"; RUN=./ntru_voting;;
	blm25-evmlr)     B="make clean; make evmlr_election.bin CONFIG=\"-DMSGS=$N -DNCAND=8 -DMIXERS=4 -DPARTIES=0\""; RUN=./evmlr_election.bin;;
	fpsw25-one-decryptor) W=$ROOT/$d/cumulative_voting; B="make clean; make CONFIG=\"-DMSGS=$N -DNCAND=8 -DLC=1 -DLS=1 -DMIXERS=0 -DPARTIES=1\" election"; RUN=./election;;
	fpsw25-four-trustees) W=$ROOT/$d/cumulative_voting; B="make clean; make CONFIG=\"-DMSGS=$N -DNCAND=8 -DLC=1 -DLS=1 -DMIXERS=0 -DPARTIES=4\" election"; RUN=./election;;
	aih26-t-evolve)  B="make election"; RUN="./build/election -nv $N -L 8";;
	*) echo "unknown directory: $d" | tee -a "$RESULTS/summary.txt"; status=1; continue;;
	esac
	L=$RESULTS/$d-$N
	echo "== $d: building ($(date +%T))"
	if ! (cd "$W" && bash -c "$B") > "$L.build.log" 2>&1; then
		echo "$d: build FAILED (see $L.build.log)" | tee -a "$RESULTS/summary.txt"; status=1; continue
	fi
	echo "== $d: running $N voters ($(date +%T))"
	(cd "$W" && $TIME $PIN $RUN) > "$L.log" 2>&1
	rc=$?
	pass=$(grep -ac '\[PASS\]' "$L.log"); fail=$(grep -ac '\[FAIL\]' "$L.log")
	wall=$(grep -a 'Elapsed (wall clock)' "$L.log" | sed 's/.*): //')
	echo "$d: exit $rc, $pass checks passed, $fail failed, ${wall:-?} wall" | tee -a "$RESULTS/summary.txt"
	[ "$rc" = 0 ] && [ "$fail" = 0 ] || status=1
done
exit $status

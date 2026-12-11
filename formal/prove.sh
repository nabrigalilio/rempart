#!/usr/bin/env bash
# Prove every lemma of rempart3.spthy, one Tamarin process per lemma.
# A single --prove run of the whole theory needs more than 7 GB; per lemma
# the peak is ~5 GB. [reuse] lemmas are proved by their own run.
#   formal/prove.sh [MEM_GB=6] [TIMEOUT_S=900]
set -u
cd "$(dirname "$0")"
MEM=${1:-6}; TMO=${2:-900}
THY=rempart3.spthy
LOGDIR=${TMPDIR:-/tmp}/rempart-tamarin; mkdir -p "$LOGDIR"
fail=0
for L in $(sed -nE 's/^lemma ([A-Za-z0-9_]+).*/\1/p' "$THY"); do
  s=$(date +%s)
  timeout "$TMO" tamarin-prover --prove="$L" "$THY" +RTS -N4 -M${MEM}G -RTS \
    > "$LOGDIR/$L.log" 2>&1
  rc=$?
  r=$(grep -E "^  $L .*(verified|falsified|incomplete)" "$LOGDIR/$L.log")
  printf '%-30s %4ss  %s\n' "$L" $(( $(date +%s) - s )) "${r:-échec (code $rc)}"
  [[ "$r" == *verified* ]] || fail=1
done
echo "journaux : $LOGDIR"
exit $fail

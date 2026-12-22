#!/bin/bash
BIN=/tmp/claude-0/s/304957330756/scratchpad/exp/target/release/ctgrind-exp
OUT=/tmp/claude-0/s/304957330756/scratchpad/exp/vg
mkdir -p $OUT
CASES="control-branch p256-scalar-invert-vartime p256-scalar-invert p256-mul p256-mulgen p256-sign p256-sign-recoverable p256-ecdh p256-h2c p224-mul p224-sign p521-mul p521-mulgen p521-sign p521-h2c k256-scalar-invert k256-mul k256-mulgen k256-sign k256-sign-recoverable k256-schnorr k256-ecdh k256-h2c bp256r1-mul bp256r1-sign sm2-sign sm2-decrypt ed448-sign ed448-mul x448"
for c in $CASES; do
  valgrind --tool=memcheck --track-origins=yes --num-callers=30 --error-exitcode=99 --log-file=$OUT/$c.log $BIN $c > $OUT/$c.out 2>&1
  rc=$?
  summ=$(grep "ERROR SUMMARY" $OUT/$c.log | sed 's/.*ERROR SUMMARY: //; s/ (suppressed.*//')
  printf "%-28s rc=%-3s %s\n" $c $rc "$summ" >> $OUT/summary.txt
done
echo DONE >> $OUT/summary.txt

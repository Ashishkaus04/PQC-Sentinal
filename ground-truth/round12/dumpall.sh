# dumpall.sh <scanner_root> <outdir>
R=$1; O=$2; mkdir -p $O; G=/tmp/PQC-Sentinel/ground-truth; P=/mnt/project-files/ground-truth
export PYTHONHASHSEED=0
for spec in "v1 $G/labels.yaml" "v2 $G/v2-holdout/labels.yaml" "v3 $G/v3-fresh/labels.yaml" "v4 $G/v4-fresh/labels.yaml" \
  "v5 $G/v5-class-probe/expected_classes.yaml" "v6 $G/v6-class-probe/expected_classes.yaml" "v7 $G/v7-class-probe/expected_classes.yaml" \
  "v8 $G/v8-fresh/expected_classes.yaml" "v9 $P/v9-popular/labels.yaml" "v10 $G/v10-fresh/labels.yaml" "v11 $P/v11-fresh/labels.yaml"; do
  set -- $spec; python3 /tmp/work/dump.py $R $1 $2 /tmp/gt/$1 $O/$1.json > $O/$1.log 2>&1 &
done; wait; cat $O/*.log

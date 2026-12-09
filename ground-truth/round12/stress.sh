# stress.sh <scanner_root> <outdir> <mode>: mode=system (desc -> "management system") | none (desc removed)
R=$1; O=$2; M=$3; mkdir -p $O; G=/tmp/PQC-Sentinel/ground-truth; P=/mnt/project-files/ground-truth
export PYTHONHASHSEED=0 STRESS_MODE=$M
for spec in "v9 $P/v9-popular/labels.yaml" "v11 $P/v11-fresh/labels.yaml" "v7 $G/v7-class-probe/expected_classes.yaml" "v8 $G/v8-fresh/expected_classes.yaml"; do
  set -- $spec; python3 /tmp/work/stressdump.py $R $1 $2 /tmp/gt/$1 $O/$1.json > $O/$1.log 2>&1 &
done; wait

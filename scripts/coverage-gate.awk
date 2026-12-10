# Decide the unit coverage floor from the profile's own statement counts.
#
# `go tool cover -func` prints one decimal, so 7015/8769 = 79.9977% is
# displayed as "80.0%". Comparing that text against 80.0 would accept a run
# below the floor. This reads the blocks instead and compares
# covered*100 with 80*total exactly.
#
# With -coverpkg=./... the same block appears once per test binary. Every copy
# carries the same statement count, and a block counts as covered when any copy
# has a non-zero count.
NR == 1 { next }
{
    statements[$1] = $2 + 0
    if ($3 + 0 > hits[$1]) hits[$1] = $3 + 0
}
END {
    total = 0
    covered = 0
    for (block in statements) {
        total += statements[block]
        if (hits[block] > 0) covered += statements[block]
    }
    if (total == 0) {
        print "::error::the coverage profile contains no statements"
        exit 1
    }
    pct = 100 * covered / total
    printf "unit coverage: %d/%d statements = %.4f%%\n", covered, total, pct
    printf "displayed by go tool cover: %.1f%% (floor 82.0%%)\n", pct
    if (covered * 100 < 82 * total) {
        printf "::error::unit coverage %d/%d statements (%.4f%%) is below the 82.0%% floor\n", covered, total, pct
        exit 1
    }
}

# Count each source line in an instrumented statement block only once.
NR > 1 && $2 > 0 {
    split($1, block, /:/); split(block[2], part, /[.,]/)
    total += $2
    if ($3 > 0) hit += $2
    for (i = part[1] + 0; i <= part[3]; i++) {
        key = block[1] ":" i
        if (!seen[key]++) lines++
        if ($3 > 0 && !covered[key]++) reached++
    }
}
END {
    if (!lines || !total) exit 1
    printf "Statements %.2f%%, instrumented lines %.2f%%\n", 100*hit/total, 100*reached/lines
    if (hit*100 < 80*total || reached*100 < 80*lines) exit 1
}

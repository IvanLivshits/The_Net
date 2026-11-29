#!/bin/sh
# Turns a cargo-mutants report into GitHub warning annotations and a job summary.
# Usage: mutants-report.sh <mutants.out directory>

out="${1:-mutants.out}"
summary="${GITHUB_STEP_SUMMARY:-/dev/stdout}"

count() {
    if [ -f "$out/$1.txt" ]; then
        grep -c . "$out/$1.txt"
    else
        echo 0
    fi
}

annotate() {
    [ -f "$out/$1.txt" ] || return 0
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        file=$(printf '%s' "$line" | cut -d: -f1)
        row=$(printf '%s' "$line" | cut -d: -f2)
        col=$(printf '%s' "$line" | cut -d: -f3)
        text=$(printf '%s' "$line" | cut -d: -f4- | sed 's/^ *//')
        echo "::warning file=$file,line=$row,col=$col,title=$2::$text"
    done <"$out/$1.txt"
}

if [ ! -d "$out" ]; then
    echo "::warning title=Mutation testing::no report found in $out"
    exit 0
fi

annotate missed "Missed mutant"
annotate timeout "Mutant timed out"

{
    echo "## Mutation testing"
    echo
    echo "| Outcome | Mutants |"
    echo "|---|---|"
    echo "| Caught | $(count caught) |"
    echo "| Missed | $(count missed) |"
    echo "| Timed out | $(count timeout) |"
    echo "| Unviable | $(count unviable) |"
    if [ "$(count missed)" -gt 0 ]; then
        echo
        echo "### Missed"
        echo
        echo '```'
        cat "$out/missed.txt"
        echo '```'
    fi
    if [ "$(count timeout)" -gt 0 ]; then
        echo
        echo "### Timed out"
        echo
        echo '```'
        cat "$out/timeout.txt"
        echo '```'
    fi
} >>"$summary"

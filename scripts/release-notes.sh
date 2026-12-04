#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "Usage: sh scripts/release-notes.sh <release-tag>" >&2
    exit 1
fi

# Match the exact version, optionally followed by the release date.
if ! awk -v heading="## [${1#v}]" '
    { sub(/\r$/, "") }
    /^## / {
        selected = ($0 == heading || index($0, heading " - ") == 1)
        if (selected) matches++
        next
    }
    selected && !/^\[[^]]+\]: / {
        if ($0 ~ /[^[:space:]]/) {
            body = body blank $0 "\n"
            blank = ""
        } else if (body != "") {
            blank = blank "\n"
        }
    }
    END {
        if (matches != 1 || body == "") exit 1
        printf "%s", body
    }
' CHANGELOG.md; then
    printf 'Expected one non-empty CHANGELOG.md section for %s.\n' "$1" >&2
    exit 1
fi

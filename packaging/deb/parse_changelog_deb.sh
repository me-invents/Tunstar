#!/usr/bin/env bash

set -euo pipefail

CHANGELOG_SRC="../../CHANGELOG.md"
CHANGELOG_DST="build/deb_src/debian/changelog"

PACKAGE="tunstar"
MAINTAINER="me-invents <me.invents@gmail.com>"
DISTRIBUTION="unstable"
URGENCY="medium"

readonly re_ver='^## (\[(Unreleased)\]|\[([0-9]+\.[0-9]+\.[0-9]+)\] - ([0-9]{4}-[0-9]{2}-[0-9]{2}))$'
readonly re_sec='^### (Added|Changed|Deprecated|Removed|Fixed|Security)$'
readonly re_bul='^- ([^[:space:]].*)$'
readonly re_link='^\[(Unreleased|[0-9]+\.[0-9]+\.[0-9]+)\]:'

# Shared parser state used globally across all functions (do not declare as local)
line=""
line_num=0
latest_ver=""

date_to_rfc2822() {
  local iso="$1"
  if [[ -n "$iso" ]]; then
    LC_ALL=C date -u -R -d "$iso 00:00:00"
  else
    LC_ALL=C date -u -R
  fi
}

find_latest_version() {
  local raw

  while IFS="" read -r raw || [[ -n "$raw" ]]; do
    raw="${raw%$'\r'}"

    if [[ "$raw" =~ $re_ver && -n "${BASH_REMATCH[3]}" ]]; then
      latest_ver="${BASH_REMATCH[3]}"
      return 0
    fi
  done < "$CHANGELOG_SRC"

  return 1
}

skip_preamble() {
  while IFS="" read -r line <&3 || [[ -n "$line" ]]; do
    ((++line_num))

    line="${line%$'\r'}"

    [[ "$line" =~ $re_ver ]] && return 0

    [[ "$line" == \#* ]] && return 1
  done

  # If version entry not found
  return 1
}

proc_body() {
  local in_block_type=1

  # in_block_type 1 - version
  # in_block_type 2 - section
  # in_block_type 3 - bullet

  while IFS="" read -r line <&3 || [[ -n "$line" ]]; do
    ((++line_num))

    line="${line%$'\r'}"
    [[ -z "$line" ]] && continue

    if [[ "$line" =~ $re_ver || "$line" =~ $re_link ]]; then
      [[ "$in_block_type" -eq 3 ]] || return 1
      return 0
    elif [[ "$line" =~ $re_sec ]]; then
      [[ "$in_block_type" -eq 1 || "$in_block_type" -eq 3 ]] || return 1
      in_block_type=2
      printf '  * [%s]\n' "${BASH_REMATCH[1]}" >&4
    elif [[ "$line" =~ $re_bul ]]; then
      [[ "$in_block_type" -eq 2 || "$in_block_type" -eq 3 ]] || return 1
      in_block_type=3
      printf '    - %s\n' "${BASH_REMATCH[1]}" >&4
    else
      return 1
    fi
  done

  line=""

  # Return code of next command is the return code of whole function
  # (0 - if last bloc was a bullet block)
  [[ "$in_block_type" -eq 3 ]]
}

proc_unreleased() {
  local date
  date="$(date_to_rfc2822 "")" || return 1

  # Substitute the current version, using +unreleased
  printf '%s (%s+unreleased) UNRELEASED; urgency=%s\n\n' "$PACKAGE" "$latest_ver" "$URGENCY" >&4

  proc_body || return 1

  printf '\n -- %s  %s\n\n' "$MAINTAINER" "$date" >&4
}

proc_version() {
  local ver="${BASH_REMATCH[3]}"

  local date
  date="$(date_to_rfc2822 "${BASH_REMATCH[4]}")" || return 1

  printf '%s (%s) %s; urgency=%s\n\n' "$PACKAGE" "$ver" "$DISTRIBUTION" "$URGENCY" >&4

  proc_body || return 1

  printf '\n -- %s  %s\n\n' "$MAINTAINER" "$date" >&4
}

parse() {
  ((++line_num))

  if ! IFS="" read -r line <&3 && [[ -z "$line" ]]; then
    return 1
  fi

  line="${line%$'\r'}"
  [[ "$line" == "# Changelog" ]] || return 1
  skip_preamble || return 1

  local allow_unreleased=1

  # Here, $line holds the first valid line, and $line_num holds its number
  while [[ -n "$line" ]]; do
    if [[ "$line" == "## [Unreleased]" ]]; then
      [[ "$allow_unreleased" -eq 1 ]] || return 1
      proc_unreleased || return 1
      allow_unreleased=0
    elif [[ "$line" =~ $re_ver ]]; then
      proc_version || return 1
      allow_unreleased=0
    elif [[ "$line" =~ $re_link ]]; then
      return 0
    else
      return 1
    fi
  done

  return 0
}

# Main logics

if [[ ! -f "$CHANGELOG_SRC" ]]; then
  echo "Error: source CHANGELOG.md not found" >&2
  exit 1
fi

if [[ ! -d "$(dirname "$CHANGELOG_DST")" ]]; then
  echo "Error: destination directory not found" >&2
  exit 1
fi

if ! find_latest_version; then
  echo "Error: no release version found in CHANGELOG.md" >&2
  exit 1
fi

exec 3< "$CHANGELOG_SRC"
exec 4> "$CHANGELOG_DST"
trap 'exec 3<&- 4>&-' EXIT

if ! parse; then
  rm -f "$CHANGELOG_DST"
  echo "Parse CHANGELOG.md error in line $line_num" >&2
  exit 1
fi

exit 0


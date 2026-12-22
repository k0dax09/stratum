#!/usr/bin/env bash
set -euo pipefail
base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(dirname "$base")
source="$base/stratum.svg"
sizes=(16 32 48 64 128 256 512)
consumers=("$repo/docs/public/stratum.svg")
if [[ -f $repo/panel/src/brand.svg ]];then consumers+=("$repo/panel/src/brand.svg");fi
case "${1:-}" in
  --check)
    for target in "${consumers[@]}"; do cmp -- "$source" "$target"; done
    for size in "${sizes[@]}"; do
      [[ $(magick identify -format '%wx%h' "$base/png/stratum-$size.png") == "${size}x${size}" ]]
    done
    [[ $(magick identify -format '%wx%h ' "$base/stratum.ico") == '16x16 32x32 48x48 64x64 ' ]]
    echo 'PASS: Stratum SVG consumers match; PNG and ICO dimensions verified'
    ;;
  '')
    command -v rsvg-convert >/dev/null
    command -v magick >/dev/null
    mkdir -p "$base/png"
    for target in "${consumers[@]}"; do cp -- "$source" "$target"; done
    for size in "${sizes[@]}"; do
      # Fit without distortion, center the transparent image on a square.
      rsvg-convert --keep-aspect-ratio --width "$size" --height "$size" "$source" |
        magick png:- -background none -gravity center -extent "${size}x${size}" -strip "$base/png/stratum-$size.png"
    done
    magick "$base/png/stratum-16.png" "$base/png/stratum-32.png" "$base/png/stratum-48.png" "$base/png/stratum-64.png" "$base/stratum.ico"
    bash "$0" --check
    ;;
  *) printf 'Usage: %s [--check]\n' "$0" >&2; exit 2 ;;
esac

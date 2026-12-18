#!/bin/sh
# Regenerates the Doxygen HTML docs and assembles the web site tree:
# doc/web/ at the root, the new-API manual under manual/ and the legacy-API
# manual under manual-legacy/. Run by the "web" target; CI deploys the
# result to GitHub Pages on release (.github/workflows/web.yaml).
set -e

top_srcdir="$1"
doc_builddir="$2"
doxygen="$3"
outdir="$4"

(cd "$doc_builddir" && "$doxygen" Doxyfile-legacy && "$doxygen" Doxyfile-radcli2)

rm -rf "$outdir"
mkdir -p "$outdir/manual" "$outdir/manual-legacy"
cp -R "$top_srcdir/doc/web/." "$outdir/"
cp -R "$doc_builddir/html/." "$outdir/manual/"
cp -R "$doc_builddir/html-legacy/." "$outdir/manual-legacy/"

echo "Web site staged in $outdir"

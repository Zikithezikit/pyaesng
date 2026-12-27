#!/usr/bin/env bash
# Put the pages of the wiki into the layout of docs/site, ready for Jekyll.
#
#     git clone https://github.com/Zikithezikit/pyaesng.wiki.git
#     scripts/site.sh pyaesng.wiki site
#
# Jekyll makes a website out of the second directory, see .github/workflows/wiki.yml.
set -euo pipefail

wiki=$1
site=$2
docs=$(cd "$(dirname "$0")/../docs" && pwd)

mkdir "$site"
cp -r "$docs"/site/. "$docs/assets/logo.svg" "$wiki"/*.md "$wiki/images" "$site"
mkdir "$site/_includes"
mv "$site/_Sidebar.md" "$site/_includes/sidebar.md"
mv "$site/_Footer.md" "$site/_includes/footer.md"
mv "$site/Home.md" "$site/index.md"
sed -i 's|(Home)|(./)|' "$site/index.md" "$site/_includes/sidebar.md"
sed -i 's|https://raw.githubusercontent.com/wiki/Zikithezikit/pyaesng/||' "$site"/*.md

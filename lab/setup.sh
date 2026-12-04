#!/bin/sh
# Lab setup: the ronin toolchain + the operator's EXTERNAL exploit repo.
# Run from lictor/lab/: sh setup.sh
#
# Lictor ships NO exploit code (AGENTS rule 5). The hand-written ronin
# exploits live in the operator's own repo, OUTSIDE this tree, and are
# used only as an opt-in reference oracle. Point this script at that
# repo with LICTOR_RONIN_REPO (a local path or a git URL); it registers
# it with ronin-repos and installs ronin-exploits.
set -e

gem list -i ronin-exploits >/dev/null 2>&1 || gem install ronin-exploits --no-document

REPO=${LICTOR_RONIN_REPO:-}
if [ -z "$REPO" ]; then
	echo "setup: set LICTOR_RONIN_REPO to your external ronin exploit repo" >&2
	echo "       (a local path or a git URL); lictor vendors no exploits." >&2
	echo "       ronin-exploits is installed; register your repo yourself:" >&2
	echo "         ronin-repos install <git-url-or-path> --name my-exploits" >&2
	exit 0
fi

# a local path is served as a file:// git URL (ronin-repos installs git
# URLs); a git URL is passed through untouched.
case "$REPO" in
*://*) REPO_URL="$REPO" ;;
*)
	cd "$REPO"
	git rev-parse --git-dir >/dev/null 2>&1 || {
		echo "setup: $REPO is not a git repo (ronin-repos installs git URLs)" >&2
		exit 1
	}
	REPO_URL="file://$(pwd)"
	cd - >/dev/null
	;;
esac

ronin-repos list 2>/dev/null | rtk grep -q lictor-oracle 2>/dev/null ||
	ronin-repos install "$REPO_URL" --name lictor-oracle ||
	ronin-repos install "$REPO_URL"

echo "lab setup done - the external oracle repo is registered:"
echo "  ronin-exploits list                 # the exact names your repo exposes"
echo "  lictor run ... --executor ronin --ronin-exploit <EXACT_NAME>"

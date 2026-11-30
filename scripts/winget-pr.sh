#!/usr/bin/env bash
# Opens the pull request that adds a ttl version to microsoft/winget-pkgs.
#
#   winget-pr.sh <version> <dir-with-the-three-manifest-files>
#
# GH_TOKEN must be a classic personal access token with the public_repo scope
# (a fine-grained token cannot open a pull request on a repository it does
# not own). The fork is made in the token owner's account when it is missing.
# Safe to run again for the same version.
set -euo pipefail

version=${1:?version} src=${2:?manifest dir}
package="tweenietomatoes.ttl"
upstream="microsoft/winget-pkgs"
path="manifests/t/tweenietomatoes/ttl/${version}"

files=("$src"/*.yaml)
[ -e "${files[0]}" ] || { echo "no manifest files in $src" >&2; exit 1; }
[ -n "${GH_TOKEN:-}" ] || { echo "GH_TOKEN is empty: set the WINGET_TOKEN secret" >&2; exit 1; }

login=$(gh api user --jq .login)
scopes=$(gh api -i user | tr -d '\r' | awk -F': ' 'tolower($1) == "x-oauth-scopes" { print $2 }')
echo "token of ${login}; classic scopes: ${scopes:-none (fine-grained token?)}"
fork="${login}/winget-pkgs"

if ! gh api "repos/${fork}" --silent 2>/dev/null; then
  echo "forking ${upstream} to ${fork}"
  gh api -X POST "repos/${upstream}/forks" --silent
  for _ in $(seq 1 60); do
    gh api "repos/${fork}/git/ref/heads/master" --silent 2>/dev/null && break
    sleep 10
  done
fi

gh api -X POST "repos/${fork}/merge-upstream" -f branch=master --silent ||
  echo "::warning::could not bring the fork up to date; using it as it is"

branch="ttl-${version}"
base=$(gh api "repos/${fork}/git/ref/heads/master" --jq .object.sha)
gh api -X POST "repos/${fork}/git/refs" -f ref="refs/heads/${branch}" -f sha="$base" --silent 2>/dev/null ||
  echo "branch ${branch} is there already"

if gh api "repos/${upstream}/contents/manifests/t/tweenietomatoes/ttl" --silent 2>/dev/null; then
  title="New version: ${package} version ${version}"
else
  title="New package: ${package} version ${version}"
fi

for f in "${files[@]}"; do
  name=${f##*/}
  args=(-f "message=${title}" -f "branch=${branch}" -f "content=$(base64 -w0 "$f")")
  old=$(gh api "repos/${fork}/contents/${path}/${name}?ref=${branch}" --jq '.sha // empty' 2>/dev/null) || old=""
  [ -z "$old" ] || args+=(-f "sha=${old}")
  gh api -X PUT "repos/${fork}/contents/${path}/${name}" "${args[@]}" --silent
  echo "pushed ${path}/${name}"
done

url=$(gh api "repos/${upstream}/pulls?head=${login}:${branch}&state=open" --jq '.[0].html_url // empty')
if [ -z "$url" ]; then
  body="Automated submission from the release workflow of https://github.com/tweenietomatoes/ttl (release: https://github.com/tweenietomatoes/ttl/releases/tag/v${version}). One package version; manifest files only, written by GoReleaser."
  url=$(gh api -X POST "repos/${upstream}/pulls" -f title="$title" -f head="${login}:${branch}" -f base=master -f body="$body" --jq .html_url)
fi
echo "pull request: ${url}"
[ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "winget pull request: ${url}" >> "$GITHUB_STEP_SUMMARY"

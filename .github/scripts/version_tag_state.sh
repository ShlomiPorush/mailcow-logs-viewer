#!/usr/bin/env bash
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: version_tag_state.sh <tag> <image>... (image: ghcr.io/owner/name or docker.io/owner/name)" >&2
  exit 2
fi

TAG=$1
shift
ACCEPT='application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json'

manifest_status() {
  curl -sS -o /dev/null -w '%{http_code}' -I -H "Authorization: Bearer $1" -H "Accept: $ACCEPT" "$2/manifests/$3"
}

tag_state() {
  local image=$1 repo=${1#*/} token_url registry_repo token
  case "$image" in
    ghcr.io/*)
      token_url="https://ghcr.io/token?scope=repository:$repo:pull"
      registry_repo="https://ghcr.io/v2/$repo" ;;
    docker.io/*)
      token_url="https://auth.docker.io/token?service=registry.docker.io&scope=repository:$repo:pull"
      registry_repo="https://registry-1.docker.io/v2/$repo" ;;
    *) echo "::error::Unsupported registry in $image" >&2; exit 1 ;;
  esac
  if ! token=$(curl -fsS "$token_url" | jq -er .token); then
    echo "::error::Could not get a read token for $image" >&2
    exit 1
  fi
  if [ "$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" "$registry_repo/tags/list?n=1")" != 200 ]; then
    echo "::error::Could not list the tags of $image, so whether $image:$TAG exists is unknown" >&2
    exit 1
  fi
  case "$(manifest_status "$token" "$registry_repo" "$TAG")" in
    404) echo absent ;;
    200) echo present ;;
    *) echo "::error::Could not check whether $image:$TAG exists" >&2; exit 1 ;;
  esac
}

present=()
absent=()
for image in "$@"; do
  state=$(tag_state "$image")
  if [ "$state" = present ]; then present+=("$image"); else absent+=("$image"); fi
done

if [ ${#present[@]} -eq 0 ]; then
  echo build
elif [ ${#absent[@]} -eq 0 ]; then
  echo skip
else
  echo "::error::$TAG is on ${present[*]} but not on ${absent[*]}. Copy it to the others by hand, see documentation/Deployment.md; a rebuild would publish another image under the same tag." >&2
  exit 1
fi

#!/usr/bin/env bash
# Mirror identical OCI digests and keyless Cosign signatures from GHCR to
# GitLab Container Registry when GITLAB_USERNAME and GITLAB_TOKEN are
# configured as repository secrets.
#
# Maintainer: Daniel G. Cosenza from FNX Labs
#
# Usage:
#   mirror-registries.sh --spec "<slug>|<digest>|<tag1,tag2,...>" [--spec ...]
#
# Optional environment variables (skip registry cleanly when unset):
#   GITLAB_USERNAME, GITLAB_TOKEN, GITLAB_NAMESPACE (default: dgcosenza/containers)
set -euo pipefail

SOURCE_OWNER="${SOURCE_OWNER:-dgcosenza}"
SPECS=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --spec)
      SPECS+=("$2")
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ "${#SPECS[@]}" -eq 0 ]; then
  echo "ERROR: at least one --spec '<slug>|<digest>|<tags>' is required." >&2
  exit 2
fi

mirror_to_registry() {
  local label="$1"
  local target_prefix="$2"

  for spec in "${SPECS[@]}"; do
    IFS='|' read -r slug digest tags_csv <<< "$spec"
    if [ -z "$slug" ] || [ -z "$digest" ] || [ -z "$tags_csv" ]; then
      echo "ERROR: invalid spec: ${spec}" >&2
      exit 2
    fi

    local src_ref="ghcr.io/${SOURCE_OWNER}/${slug}@${digest}"
    local dst_repo="${target_prefix}/${slug}"

    IFS=',' read -r -a tag_arr <<< "$tags_csv"
    local first_tag="${tag_arr[0]}"

    echo "==> [${label}] Copying ${src_ref} -> ${dst_repo}:${first_tag}"
    crane copy "${src_ref}" "${dst_repo}:${first_tag}"

    local t
    for t in "${tag_arr[@]:1}"; do
      [ -n "$t" ] && crane tag "${dst_repo}@${digest}" "$t"
    done

    local mirrored_digest
    mirrored_digest="$(crane digest "${dst_repo}:${first_tag}")"
    if [ "${mirrored_digest}" != "${digest}" ]; then
      echo "ERROR: [${label}] digest mismatch for ${dst_repo}: expected ${digest}, got ${mirrored_digest}" >&2
      exit 1
    fi
    echo "==> [${label}] Verified identical digest: ${dst_repo}@${mirrored_digest}"

    if command -v cosign >/dev/null 2>&1; then
      echo "==> [${label}] Signing ${dst_repo}@${digest} with Cosign OIDC"
      cosign sign --yes "${dst_repo}@${digest}"
      local plat_digests
      plat_digests="$(crane manifest "${src_ref}" | jq -r '.manifests[]? | select((.platform.os // "") != "" and (.platform.os // "") != "unknown") | .digest' || true)"
      local pd
      for pd in $plat_digests; do
        [ -n "$pd" ] && cosign sign --yes "${dst_repo}@${pd}"
      done
    fi
  done
}

if [ -n "${GITLAB_USERNAME:-}" ] && [ -n "${GITLAB_TOKEN:-}" ]; then
  GITLAB_NS="${GITLAB_NAMESPACE:-${SOURCE_OWNER}/containers}"
  printf '%s' "${GITLAB_TOKEN}" | crane auth login registry.gitlab.com -u "${GITLAB_USERNAME}" --password-stdin
  mirror_to_registry "GitLab" "registry.gitlab.com/${GITLAB_NS}"
else
  echo "Skipping GitLab mirror (GITLAB_USERNAME/GITLAB_TOKEN not configured)."
fi

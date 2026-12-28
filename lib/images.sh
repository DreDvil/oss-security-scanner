#!/usr/bin/env bash
# Use multi-platform manifest digests, not architecture-specific image IDs.
SEMGREP_IMAGE="semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40"
TRIVY_IMAGE="aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
HADOLINT_IMAGE="hadolint/hadolint@sha256:e4093683fae651e75680fc691340cc9c1b800f207c9f7a87e60d25658bd8ae57"
GRYPE_IMAGE="anchore/grype@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77"
SYFT_IMAGE="anchore/syft:v1.45.1@sha256:c6d5719f48f5a5986acf2847eb1ed7c53176e712d5721fcd156184cfb262f6eb"
VT_IMAGE_LOCAL="vt-cli:local"
ACTIONLINT_IMAGE="rhysd/actionlint@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667"
ZIZMOR_IMAGE="ghcr.io/zizmorcore/zizmor@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516"
SHELLCHECK_IMAGE="koalaman/shellcheck@sha256:c9a9cafadb136460fb5a362f6d111427486be1762adb3493d80a56a53c1cc00f"
GITLEAKS_IMAGE="zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
CLAMAV_IMAGE="clamav/clamav@sha256:46eb6eaa5c37f92e472b9347090a5bb09f6d2ed57a0fce36af0843ddea98eddd"

# Preserve upstream repository paths and immutable digests on internal mirrors.
if [[ -n "${SCANNER_REGISTRY:-}" ]]; then
  if ! [[ "$SCANNER_REGISTRY" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*(:[0-9]+)?(/[a-zA-Z0-9_.-]+)*/?$ ]]; then
    echo 'Invalid SCANNER_REGISTRY (expected host[:port][/prefix])' >&2
    exit 2
  fi
  for scanner_var in SEMGREP TRIVY GRYPE SYFT HADOLINT ACTIONLINT ZIZMOR SHELLCHECK GITLEAKS CLAMAV; do
    scanner_var=${scanner_var}_IMAGE
    printf -v "$scanner_var" '%s/%s' "${SCANNER_REGISTRY%/}" "${!scanner_var}"
  done
  unset scanner_var
fi

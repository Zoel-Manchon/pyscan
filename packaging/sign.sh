#!/usr/bin/env bash
# The signing hook for release builds. CI runs it only when the repository
# variable PYSCAN_SIGNING is "on", after pyscan.exe is built and self-tested
# and before the checksums are taken, so SHA256SUMS covers the signed files.
#
#   packaging/sign.sh <folder>
#
# pyscan ships no signing key and signs nothing itself. Put your organisation's
# signing here: Authenticode with signtool and a certificate from a secret or a
# cloud HSM, or Sigstore (cosign sign-blob) for the SBOM and checksums. It must
# change files in place and exit non-zero on any failure, which fails the build.
set -euo pipefail
folder="${1:?usage: packaging/sign.sh <folder>}"
echo "packaging/sign.sh: no signing is configured for ${folder}." >&2
echo "Edit packaging/sign.sh to sign with your own key, or set PYSCAN_SIGNING to off." >&2
exit 1

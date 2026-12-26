#!/usr/bin/env bash
set -euo pipefail
ACTION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${ACTION_DIR}/src:${PYTHONPATH:-}"
TARGET="${INPUT_PATH:?path input is required}"
FORMAT="${INPUT_FORMAT:-auto}"
FAIL_ON="${INPUT_FAIL_ON:-error}"
if [[ "${FAIL_ON}" == "never" ]]; then
  FAIL_ON="none"
fi
ARGS=(analyze "${TARGET}" --input-format "${FORMAT}" --fail-on "${FAIL_ON}")
[[ -n "${INPUT_ROBOTS:-}" ]] && ARGS+=(--robots "${INPUT_ROBOTS}")
[[ -n "${INPUT_SITEMAP:-}" ]] && ARGS+=(--sitemap "${INPUT_SITEMAP}")
[[ -n "${INPUT_LLMS_TXT:-}" ]] && ARGS+=(--llms-txt "${INPUT_LLMS_TXT}")
[[ -n "${INPUT_IP_RANGES:-}" ]] && ARGS+=(--ip-ranges "${INPUT_IP_RANGES}")
[[ -n "${INPUT_BASELINE:-}" ]] && ARGS+=(--baseline "${INPUT_BASELINE}")

if [[ -n "${INPUT_SARIF_FILE:-}" ]]; then
  python3 -m remmap_ai_crawl_log "${ARGS[@]}" --format sarif --output "${INPUT_SARIF_FILE}"
  python3 -m remmap_ai_crawl_log "${ARGS[@]}"
else
  python3 -m remmap_ai_crawl_log "${ARGS[@]}"
fi

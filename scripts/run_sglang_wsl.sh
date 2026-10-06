#!/usr/bin/env bash
set -euo pipefail

export CUDA_HOME="${CUDA_HOME:-/usr/local/cuda-13.0}"
export PATH="${CUDA_HOME}/bin:${PATH}"
export FLASHINFER_CUDA_ARCH_LIST="${FLASHINFER_CUDA_ARCH_LIST:-12.0f}"

unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy

if [[ ! -x "${CUDA_HOME}/bin/nvcc" ]]; then
  echo "CUDA compiler not found: ${CUDA_HOME}/bin/nvcc" >&2
  exit 2
fi

if [[ "$("${CUDA_HOME}/bin/nvcc" --version | grep -c "release 13.0")" -eq 0 ]]; then
  echo "CUDA 13.0 nvcc is required for the RTX 5090 runtime" >&2
  "${CUDA_HOME}/bin/nvcc" --version >&2
  exit 2
fi

exec /home/peter/venv-sglang/bin/python /home/peter/venv-sglang/bin/sglang serve \
  --model-path "${ZRO_SGLANG_MODEL_PATH:-/home/peter/kairo-models/Qwen2.5-0.5B-Instruct}" \
  --host "${ZRO_SGLANG_HOST:-127.0.0.1}" \
  --port "${ZRO_SGLANG_PORT:-30000}" \
  --disable-radix-cache \
  --attention-backend torch_native \
  --decode-attention-backend torch_native \
  --prefill-attention-backend torch_native \
  --sampling-backend pytorch \
  --bf16-gemm-backend torch \
  --cuda-graph-backend-decode disabled \
  --cuda-graph-backend-prefill disabled

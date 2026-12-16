# CPU server for amd64 and arm64. Cache the model at build time for offline starts.
FROM ghcr.io/ggml-org/llama.cpp:server@sha256:e3f7294ef852457f7eaebcd34bf021e26a5d3433d5f8f01183787debd3e109ca
ADD --chmod=0444 --checksum=sha256:263215c3cadd6e16740741a7624ab4cbb6c8e777688bd5331ecfbf5681c2f8ed \
    https://huggingface.co/second-state/All-MiniLM-L6-v2-Embedding-GGUF/resolve/544f204f2eaa2d71361ffc74d6df7170285b286a/all-MiniLM-L6-v2-Q8_0.gguf /model.gguf
USER 65532:65532

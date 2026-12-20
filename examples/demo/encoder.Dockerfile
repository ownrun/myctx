# The demo needs CPU embeddings and a local health check. Keep FFmpeg out of
# both the runtime and the build by fetching the upstream CPU release directly.
FROM docker.io/library/debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747 AS runtime
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl libgomp1 libstdc++6 && \
    rm -rf /var/lib/apt/lists/*

FROM runtime AS encoder
# Keep all CPU variants so llama.cpp can select instructions on the user's host.
RUN set -eu; \
    case "$(dpkg --print-architecture)" in \
      amd64) arch=x64; sha=20bc773e5520fd593df1cd7f51d9845f4b7e565296fbda940db739727358ba83 ;; \
      arm64) arch=arm64; sha=d8d87879ea308f4f3e6bfcd2ed2b913e39da20d1da890958607be6aa51494580 ;; \
      *) echo "Expected amd64 or arm64" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --retry 3 -o /tmp/llama.tar.gz \
      "https://github.com/ggml-org/llama.cpp/releases/download/b13368/llama-b13368-bin-ubuntu-$arch.tar.gz"; \
    echo "$sha  /tmp/llama.tar.gz" | sha256sum -c -; \
    mkdir /app; \
    tar -xzf /tmp/llama.tar.gz -C /app --strip-components=1 --wildcards \
      --exclude='*/libggml-rpc.so' '*/llama-server' '*/lib*.so*' '*/LICENSE'

FROM runtime
COPY --from=encoder /app /app
ADD --chmod=0444 --checksum=sha256:263215c3cadd6e16740741a7624ab4cbb6c8e777688bd5331ecfbf5681c2f8ed \
    https://huggingface.co/second-state/All-MiniLM-L6-v2-Embedding-GGUF/resolve/544f204f2eaa2d71361ffc74d6df7170285b286a/all-MiniLM-L6-v2-Q8_0.gguf /model.gguf
ENV LLAMA_ARG_PORT=8080 LD_LIBRARY_PATH=/app
WORKDIR /app
USER 65532:65532
ENTRYPOINT ["/app/llama-server"]

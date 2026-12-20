# TEI publishes separate CPU images. Bundle the matching MiniLM ONNX weights
# at build time so the demo needs neither a model cache nor network access at startup.
ARG TARGETARCH
ARG MODEL=https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/1110a243fdf4706b3f48f1d95db1a4f5529b4d41

FROM ghcr.io/huggingface/text-embeddings-inference:cpu-1.10@sha256:65757d88b73e0a897d63716e4069116e90789b3dd7524dab420133f175e3718f AS tei-amd64
ARG MODEL
ADD --chmod=0444 --checksum=sha256:b941bf19f1f1283680f449fa6a7336bb5600bdcd5f84d10ddc5cd72218a0fd21 \
    ${MODEL}/onnx/model_quint8_avx2.onnx /model/onnx/model.onnx

FROM ghcr.io/huggingface/text-embeddings-inference:cpu-arm64-1.10@sha256:87deff984691099dd5339bfb9dea0da0cd70536915fd4b7369cc6fdf01163f81 AS tei-arm64
ARG MODEL
ADD --chmod=0444 --checksum=sha256:4278337fd0ff3c68bfb6291042cad8ab363e1d9fbc43dcb499fe91c871902474 \
    ${MODEL}/onnx/model_qint8_arm64.onnx /model/onnx/model.onnx

FROM tei-${TARGETARCH}
ARG MODEL
ADD --chmod=0444 --checksum=sha256:953f9c0d463486b10a6871cc2fd59f223b2c70184f49815e7efbcab5d8908b41 \
    ${MODEL}/config.json /model/config.json
ADD --chmod=0444 --checksum=sha256:be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037 \
    ${MODEL}/tokenizer.json /model/tokenizer.json
ADD --chmod=0444 --checksum=sha256:fc1993fde0a95c24ec6c022539d41cf6e2f7c9721e5415d6fb6897472a9cd4b7 \
    ${MODEL}/sentence_bert_config.json /model/sentence_bert_config.json
# BuildKit can apply the ADD file mode to newly created parent directories.
RUN chmod 0755 /model /model/onnx
ENV HF_HUB_OFFLINE=1
USER 65532:65532

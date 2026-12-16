FROM docker.io/library/python:3.13-slim-bookworm
ARG OCR_PACKAGES="tesseract-ocr-eng"
RUN apt-get update && apt-get install -y --no-install-recommends poppler-utils tesseract-ocr $OCR_PACKAGES \
    && rm -rf /var/lib/apt/lists/*
COPY extract.py /app/extract.py
USER 65532:65532
ENTRYPOINT ["python3", "-I", "-B", "/app/extract.py"]

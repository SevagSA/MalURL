# Isolated environment for collecting (possibly malicious) pages and training.
#   docker build -t phishdet -f phishing_detection/Dockerfile .
#   docker run --rm -e PHISHTANK_APP_KEY -v "$PWD/phishing_detection/data:/app/phishing_detection/data" \
#              -v "$PWD/phishing_detection/models:/app/phishing_detection/models" \
#              --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
#              phishdet collect-phishing --limit 1500
# No browser, no JavaScript engine: pages are only downloaded and parsed.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY phishing_detection/requirements.txt /app/phishing_detection/requirements.txt
RUN pip install --no-cache-dir -r /app/phishing_detection/requirements.txt
COPY phishing_detection /app/phishing_detection
RUN useradd --create-home --uid 10001 collector && mkdir -p /app/phishing_detection/data /app/phishing_detection/models \
    && chown -R collector /app/phishing_detection/data /app/phishing_detection/models
USER collector
ENTRYPOINT ["python", "-m", "phishing_detection.main"]
CMD ["--help"]

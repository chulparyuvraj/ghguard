# GHGuard scoring API.  Build: docker build -t ghguard .   Run: docker run -p 8000:8000 -e GHGUARD_API_KEY=change-me ghguard
FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu
COPY requirements.txt requirements-api.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-api.txt
COPY scripts ./scripts
COPY service ./service
COPY artifacts ./artifacts
RUN useradd --create-home app && chown -R app /app
USER app
ENV PYTHONUNBUFFERED=1
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health')" || exit 1
CMD ["uvicorn", "service.api:app", "--host", "0.0.0.0", "--port", "8000"]

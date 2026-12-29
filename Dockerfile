FROM python:3.12-slim

WORKDIR /app

# Install ffmpeg for HLS transcoding
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg \
    && rm -rf /var/lib/apt/lists/*

# Install deps first for layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy only the runtime application files. Explicit paths (rather than
# `COPY . .`) guarantee vault data (data/, *.db), venvs, caches, and secrets
# are never baked into the image, even if .dockerignore is edited. Runtime
# data arrives via the bind mount in docker-compose.yml.
COPY app.py config.py crypto.py models.py transcoder.py run.py ./
COPY core/ ./core/
COPY static/ ./static/
COPY templates/ ./templates/

# Create empty data directory placeholder (shadowed by the compose bind mount)
RUN mkdir -p /app/data

EXPOSE 5000

CMD ["python", "run.py"]

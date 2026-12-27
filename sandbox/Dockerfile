FROM mcr.microsoft.com/playwright/python:v1.49.0-jammy

WORKDIR /app
COPY tara.py /app/tara.py

RUN pip install --no-cache-dir playwright==1.49.0
RUN useradd -m tarayici && chown -R tarayici:tarayici /app
USER tarayici

ENTRYPOINT ["python", "/app/tara.py"]

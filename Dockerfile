FROM python:3.11-slim

# Prevent Python from writing .pyc files and buffer stdout for instant JSON audit logs
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Create a non-root user so the container never runs with root privileges
RUN useradd --create-home --shell /bin/bash gatewayuser

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=gatewayuser:gatewayuser app/ ./app/
COPY --chown=gatewayuser:gatewayuser test/ ./test/
COPY --chown=gatewayuser:gatewayuser pytest.ini .

USER gatewayuser

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
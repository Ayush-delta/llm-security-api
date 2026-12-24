.PHONY: run test up down

run:
	.venv/bin/uvicorn app.main:app --reload --port 8000

test:
	.venv/bin/pytest -v

up:
	docker compose up --build -d

down:
	docker compose down

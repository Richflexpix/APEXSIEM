.PHONY: up down build logs restart clean shell-backend test lint

up:
	docker compose up -d

down:
	docker compose down

build:
	docker compose build

logs:
	docker compose logs -f

restart:
	docker compose restart

clean:
	docker compose down -v
	rm -rf data/apex.db data/events.db

shell-backend:
	docker compose exec backend bash

test:
	docker compose exec backend pytest tests/ -v

lint:
	docker compose exec backend ruff check .
	docker compose exec backend mypy .

send-test-syslog:
	echo "<34>May  9 12:00:00 testhost sshd[1234]: Failed password for root from 10.0.0.1 port 22 ssh2" | nc -u localhost 514

send-test-http:
	curl -s -X POST http://localhost:8514/ingest \
	  -H "Content-Type: application/json" \
	  -d '{"timestamp":"2024-05-09T12:00:00Z","host":"testhost","message":"User admin logged in from 10.0.0.1","event_type":"authentication","outcome":"success"}' | jq .

status:
	docker compose ps
	@echo ""
	@echo "API Health:"
	@curl -s http://localhost:8000/health | jq .

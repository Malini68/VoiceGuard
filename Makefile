.PHONY: run test

run:
	docker build -t yubi-voice-audit .
	docker run --rm -p 8000:8000 -v voiceguard-data:/data yubi-voice-audit

test:
	python -m pytest -q

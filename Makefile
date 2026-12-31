.PHONY: test scan secrets

test:
	python3 -m unittest discover -s tests -v

scan:
	python3 scripts/security_scan.py app/
	python3 scripts/security_scan.py examples/; test $$? -eq 1

# Needs the gitleaks binary: the gate must catch planted secrets, then the history must be clean.
secrets:
	python3 scripts/prove_secret_gate.py
	gitleaks git . --config .gitleaks.toml --no-banner --redact

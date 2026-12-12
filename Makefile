.PHONY: test scan

test:
	python3 -m unittest discover -s tests -v

scan:
	python3 scripts/security_scan.py app/
	python3 scripts/security_scan.py examples/; test $$? -eq 1

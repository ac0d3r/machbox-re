.PHONY: all test lint check dist clean

# tools/retool is Python 3.9 (the Command Line Tools'), standard library
# only: nothing to build.
PYTHON ?= /usr/bin/python3

all: test

test:
	$(PYTHON) -m unittest discover -s tests

# With uv: ruff (pyflakes, pycodestyle) for Python 3.9, and plugin.yml
# against machbox's schema.
SCHEMA ?= https://raw.githubusercontent.com/ac0d3r/machbox/main/docs/plugin.schema.json
lint:
	uvx ruff check --target-version py39 --select E,F,W --ignore E501 tools/retool tools/*.py tests
	uvx check-jsonschema --schemafile $(SCHEMA) plugin.yml

check: lint test

# The release: plugin.yml and tools/, as machbox shares them with the guest.
# VERSION=X.Y.Z sets the packaged plugin.yml's version.
dist:
	rm -rf dist && mkdir -p dist/machbox-re
	cp plugin.yml dist/machbox-re/
	cp -R tools dist/machbox-re/
	if [ -n "$(VERSION)" ]; then \
		sed "s/^version:.*/version: $(VERSION)/" plugin.yml > dist/machbox-re/plugin.yml; \
		grep -qx "version: $(VERSION)" dist/machbox-re/plugin.yml; \
	fi
	COPYFILE_DISABLE=1 tar -czf machbox-re.tar.gz -C dist machbox-re
	shasum -a 256 machbox-re.tar.gz > machbox-re.tar.gz.sha256

clean:
	rm -rf dist machbox-re.tar.gz machbox-re.tar.gz.sha256

IMAGE ?= plone-csp-reporting:test
NODE_VERSION := $(shell sed -n 's/^ARG NODE_VERSION=//p' Dockerfile)
VARNISH_VERSION ?= 9.1

.PHONY: build test test-node test-vcl test-image release

build:
	docker build -t $(IMAGE) .

test: test-node test-vcl test-image
	@echo "All tests passed."

# The tests of src/, with the Node of the image.
test-node:
	docker run --rm -v "$(CURDIR):/app:ro" -w /app node:$(NODE_VERSION)-alpine node --test

# varnishtest for vcl/csp-reporting.vcl.
test-vcl:
	docker run --rm -v "$(CURDIR)/vcl:/vcl:ro" -v "$(CURDIR)/test:/tests:ro" --entrypoint varnishtest \
		varnish:$(VARNISH_VERSION) $(addprefix /tests/,$(notdir $(wildcard test/*.vtc)))

# The image: healthy, a report answered with 204, and its count logged when
# the container stops.
test-image: build
	./test/image.sh $(IMAGE)

# A release with zest.releaser, from an up to date main: the version from
# version.txt, CHANGES.md, a tag, back to development, push.  CI builds the
# image from the tag.
release:
	@test "$$(git branch --show-current)" = "main" || { echo "Release from main, not $$(git branch --show-current)."; exit 1; }
	git fetch origin main
	@test "$$(git rev-parse HEAD)" = "$$(git rev-parse origin/main)" || { echo "main is not the same as origin/main: pull or push first."; exit 1; }
	uvx --from zest.releaser fullrelease

.DEFAULT_GOAL := test

export GO111MODULE := on
export SHELL := /bin/bash

GOPKG := github.com/veraison/go-cose

include mk/lint.mk

TEST_ARGS ?= -v -race

.PHONY: all
all:
	go build ./...

.PHONY: test
test:
	go test $(GOTEST_ARGS) $(TEST_ARGS) $(GOPKG)


include mk/cover.mk

presubmit:
	@echo
	@echo ">>> Check that the coverage figures"
	@echo
	$(MAKE) coverage
	@echo
	@echo ">>> Fix any lint error"
	@echo
	$(MAKE) lint

.PHONY: licenses
licenses: ; @./scripts/licenses.sh

.PHONY: help
help:
	@echo "Available targets:"
	@echo "  * test:       run unit tests for $(GOPKG)"
	@echo "  * coverage:   run a check to make sure that unit test coverage is above a pre-determined threshold"
	@echo "  * licenses:   check licenses of dependent packages"
	@echo "  * lint:       lint sources using .golangci.yml"
	@echo "  * presubmit:  check you are ready to push your local branch to remote"
	@echo "  * help:       print this menu"

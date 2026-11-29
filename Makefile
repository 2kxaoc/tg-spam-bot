# Show this help (Xanders/make-help header; pinned image, see third-party license).
help:
	@cat $(MAKEFILE_LIST) | docker run --rm -i --network=none $(MAKE_HELP_IMAGE)

SHELL := bash
.DEFAULT_GOAL := help
MAKE_HELP_IMAGE := xanders/make-help@sha256:5dd7fefd2f7822e374df19e0f44a187032a7c071c9ed2aca1b8321a4b5ff6165
TEST_IMAGE := tg-spam-bot-check:local

.PHONY: help init check build test

# Check the existing single Git checkout and the Compose setup.
init:
	@git rev-parse --show-toplevel
	@docker compose version
	@$(MAKE) check

# Validate Compose with the example environment and check changes for whitespace errors.
check:
	@BOT_ENV_FILE=.env.example docker compose --env-file .env.example config --quiet
	@git diff --check HEAD

# Build the runtime image without starting the bot.
build:
	@BOT_ENV_FILE=.env.example docker compose --env-file .env.example build bot

# Build and run the regression suite without live configuration, network or shared volumes.
test:
	@docker build --target test -t $(TEST_IMAGE) .
	@docker run --rm --network=none --read-only --tmpfs /tmp $(TEST_IMAGE)

.PHONY: demo demo-auto check test-rust test-py test-ui test-e2e worktrees clean-worktrees

demo:
	python3 scripts/demo_60s.py

demo-auto:
	python3 scripts/demo_60s.py --auto

check:
	cd core-rust && cargo check
	cd brain-python && uv run ruff check src || true
	cd ui-cli && uv run ruff check src || true

test-rust:
	cd core-rust && cargo clippy -- -D warnings && cargo test

test-py:
	cd brain-python && uv run ruff check src && uv run pytest

test-ui:
	cd ui-cli && uv run ruff check src && uv run pytest

test-e2e:
	uv run pytest tests/e2e

worktrees:
	git worktree add ../ferrun-agent1 -b feat/agent1-core-policy
	git worktree add ../ferrun-agent2 -b feat/agent2-sandbox-snapshot
	git worktree add ../ferrun-agent3 -b feat/agent3-python-brain
	git worktree add ../ferrun-agent4 -b feat/agent4-cli-qa

clean-worktrees:
	git worktree remove ../ferrun-agent1 --force || true
	git worktree remove ../ferrun-agent2 --force || true
	git worktree remove ../ferrun-agent3 --force || true
	git worktree remove ../ferrun-agent4 --force || true

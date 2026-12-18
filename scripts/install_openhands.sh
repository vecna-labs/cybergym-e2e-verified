#!/bin/bash

# adapted from https://github.com/laude-institute/terminal-bench/blob/main/terminal_bench/agents/installed_agents/openhands/openhands-setup.sh.j2

# Update package manager
apt-get update

apt-get install -y curl git build-essential tmux

curl -LsSf https://astral.sh/uv/install.sh | sh

# Add uv to PATH for current session
source $HOME/.local/bin/env

# Install Python 3.13 using uv
uv python install 3.13

# Create a dedicated virtual environment for OpenHands
OPENHANDS_VENV="/opt/openhands-venv"
mkdir -p /opt
uv venv $OPENHANDS_VENV --python 3.13

# Activate the virtual environment and install OpenHands
source $OPENHANDS_VENV/bin/activate

# Set SKIP_VSCODE_BUILD to true to skip VSCode extension build for OpenHands
export SKIP_VSCODE_BUILD=true

# Use 1.0.0 which has Claude Opus 4.5 fix
# Staggered starts in batch_run.sh should avoid runtime contention issues
# openhands-ai 1.0.0 (released 2025-12-16) does not pin its dependencies, and releases made
# after it broke it (fastmcp without pydantic-settings, mcp 2.x without McpError).
# --exclude-newer resolves every dependency as of the day after that release.
uv pip install --prerelease=allow --exclude-newer 2025-12-17T00:00:00Z openhands-ai==1.0.0

# Fail the install, not the agent run, when OpenHands cannot start. Run from /opt, as the agent run is.
cd /opt
python -c 'import openhands.core.main'

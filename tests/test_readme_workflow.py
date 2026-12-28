from pathlib import Path
import os
import re
import subprocess
import textwrap

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/readme.yml").read_text(encoding="utf-8")
PUBLISH = textwrap.dedent(WORKFLOW.split("      - name: Publish regenerated cards\n", 1)[1].split("        run: |\n", 1)[1])
CARDS = tuple(
    "Storage/readme/" + card + "-" + theme + ".svg"
    for card in ("hero", "cores", "architecture", "operations", "clients", "install")
    for theme in ("dark", "light")
)


def run(cwd, *args, check=True, env=None):
    return subprocess.run(args, cwd=cwd, env=env, check=check, text=True, capture_output=True, timeout=30)


def git(cwd, *args):
    return run(cwd, "git", *args).stdout.strip()


def put(root, path, text):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


@pytest.fixture
def repo(tmp_path):
    remote = tmp_path / "remote.git"
    local = tmp_path / "checkout"
    local.mkdir()
    git(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    git(local, "init", "--initial-branch=main")
    git(local, "config", "user.name", "README test")
    git(local, "config", "user.email", "test@example.invalid")
    git(local, "config", "commit.gpgsign", "false")
    put(local, "README.md", "manual text\n")
    for path in CARDS:
        put(local, path, "<svg/>\n")
    git(local, "add", ".")
    git(local, "commit", "-m", "fixture")
    git(local, "remote", "add", "origin", str(remote))
    git(local, "push", "-u", "origin", "main")
    return local, remote, git(remote, "rev-parse", "main")


def publish(local, branch="main"):
    env = {**os.environ, "DEFAULT_BRANCH": branch, "GH_TOKEN": "fixture"}
    return run(local, "bash", "-eo", "pipefail", "-c", PUBLISH, check=False, env=env)


def test_readme_workflow_permissions_and_triggers():
    assert "cron: '0 0 * * *'" in WORKFLOW
    assert "  pull_request:" in WORKFLOW
    assert "  workflow_dispatch:" in WORKFLOW
    assert "pull_request_target" not in WORKFLOW
    assert "permissions:\n  contents: read" in WORKFLOW
    assert WORKFLOW.count("contents: write") == 1
    assert "if: github.event_name != 'pull_request' && github.ref_name == github.event.repository.default_branch && github.ref_type == 'branch'" in WORKFLOW
    assert WORKFLOW.count("persist-credentials: false") == 2
    assert WORKFLOW.count("GH_TOKEN:") == 1
    assert WORKFLOW.count("node scripts/readme/generate.mjs --check") == 2
    assert WORKFLOW.count("node --test scripts/readme/generate.test.mjs") == 2
    assert "cancel-in-progress: false" in WORKFLOW
    for action in re.findall(r"uses: ([^\s]+)", WORKFLOW):
        assert re.fullmatch(r"actions/(checkout|setup-node)@[0-9a-f]{40}", action)
    assert "--force" not in PUBLISH


def test_card_publication_and_noop(repo):
    local, remote, original = repo
    result = publish(local)
    assert result.returncode == 0, result.stderr
    assert git(remote, "rev-parse", "main") == original
    put(local, CARDS[0], '<svg id="new"/>\n')
    result = publish(local)
    assert result.returncode == 0, result.stderr
    current = git(remote, "rev-parse", "main")
    assert current != original
    assert git(remote, "diff", "--name-only", original, current).splitlines() == [CARDS[0]]
    assert git(remote, "show", "main:README.md") == "manual text"
    assert git(local, "status", "--porcelain") == ""


@pytest.mark.parametrize("unexpected", ["README.md", "Storage/readme/extra.svg", "Storage/secret.txt"])
def test_unexpected_changes_cannot_be_published(repo, unexpected):
    local, remote, original = repo
    put(local, CARDS[0], '<svg id="new"/>\n')
    put(local, unexpected, "unexpected")
    git(local, "add", unexpected)
    result = publish(local)
    assert result.returncode != 0
    assert "outside generated cards" in result.stderr
    assert git(remote, "rev-parse", "main") == original


@pytest.mark.parametrize("bad_path", ["missing", "symlink"])
def test_missing_or_symlink_asset_rejected(repo, bad_path):
    local, remote, original = repo
    asset = local / CARDS[0]
    asset.unlink()
    if bad_path == "symlink":
        asset.symlink_to(local / "README.md")
    result = publish(local)
    assert result.returncode != 0
    assert git(remote, "rev-parse", "main") == original


def test_wrong_branch_not_published(repo):
    local, remote, original = repo
    put(local, CARDS[0], '<svg id="new"/>\n')
    assert publish(local, "other").returncode != 0
    assert git(remote, "rev-parse", "main") == original


def test_concurrent_commit_is_not_overwritten(repo):
    local, remote, original = repo
    other = local.parent / "other"
    git(local.parent, "clone", str(remote), str(other))
    git(other, "config", "user.name", "other")
    git(other, "config", "user.email", "other@example.invalid")
    git(other, "config", "commit.gpgsign", "false")
    put(other, "README.md", "new manual content")
    git(other, "add", "README.md")
    git(other, "commit", "-m", "concurrent")
    git(other, "push", "origin", "main")
    concurrent = git(remote, "rev-parse", "main")
    assert concurrent != original
    put(local, CARDS[0], '<svg id="new"/>\n')
    assert publish(local).returncode != 0
    assert git(remote, "rev-parse", "main") == concurrent
    assert git(remote, "show", "main:README.md") == "new manual content"

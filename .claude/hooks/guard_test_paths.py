#!/usr/bin/env python3
"""PreToolUse guard: the attack-test-writer subagent writes tests only
(Go reviewer round 6, item 24: the guard-hook incident hardening).

Claude Code sends "agent_type" in the hook input when a tool call comes
from a subagent. For agent_type "attack-test-writer" this hook allows:

  Edit/Write/MultiEdit/NotebookEdit
    * *_test.go files and files under a testdata/ directory (fuzz corpora
      live in testdata/fuzz/), inside this repository;
    * its own report: a file named attack-test-writer-report*.md directly
      in /tmp or a /tmp/claude-*/ scratch directory.
    Never production code, .claude/, .github/, policy.json, CLAUDE.md,
    the Makefile or .golangci.yml, and never through a symlink that leads
    out of these paths.
  Bash
    * only read-only commands and the test commands it needs (make test,
      go test, go vet, gofmt -l/-d, git status/diff/log/show, git add of
      test paths); no redirection, command substitution or tee.

Every other tool call, and every call from other agents, is left to the
other hooks. Exit 2 blocks, with the reason on stderr.
"""
import fnmatch
import json
import os
import re
import shlex
import sys

AGENT = "attack-test-writer"
FORBIDDEN = [".claude/*", ".github/*", "CLAUDE.md", "Makefile", ".golangci.yml", "*policy.json"]
REPORT = re.compile(r"^/tmp/(claude-[^/]+/(.+/)?)?attack-test-writer-report[A-Za-z0-9_.-]*\.md$")
READ_ONLY = {"ls", "cat", "head", "tail", "wc", "grep", "rg", "diff", "pwd", "true"}
FIND_ACTIONS = {"-exec", "-execdir", "-delete", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"}


def block(msg: str) -> None:
    print(f"BLOCKED by guard_test_paths ({AGENT}): {msg}", file=sys.stderr)
    sys.exit(2)


def repo_rel(path: str, project: str):
    """Repository-relative form of an absolute, normalised path, or None if
    it is outside the repository (a worktree counts as inside). The path is
    not resolved here; callers check the resolved path separately."""
    m = re.search(r"/\.claude/worktrees/[^/]+/(.+)$", path)
    if m:
        return m.group(1)
    for root in {os.path.normpath(project), os.path.realpath(project)} if project else ():
        if path.startswith(root.rstrip("/") + "/"):
            return path[len(root.rstrip("/")) + 1:]
    return None


def test_path(rel: str) -> bool:
    if any(fnmatch.fnmatch(rel, p) for p in FORBIDDEN):
        return False
    parts = rel.split("/")
    if ".." in parts or not rel:
        return False
    return rel.endswith("_test.go") or "testdata" in parts[:-1]


def check_file(tool_input: dict, project: str) -> None:
    path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
    if not path:
        block("no file path")
    norm = os.path.normpath(os.path.join(project, path))
    real = os.path.realpath(norm)
    if REPORT.match(norm) and real == norm:
        return
    # Both the name given and where it leads must be test paths, so a
    # symlink named like a test cannot reach production code.
    for candidate in (norm, real):
        rel = repo_rel(candidate, project)
        if rel is None or not test_path(rel):
            block(f"'{path}' is not a test path. This agent writes only *_test.go files, "
                  "testdata/ files and its own /tmp report; never production code, "
                  ".claude/, .github/ or policy.json.")


def segments(cmd: str):
    for seg in re.split(r"&&|\|\||;|\||\n", cmd):
        if seg.strip():
            yield seg.strip()


def check_bash(cmd: str, project: str) -> None:
    if re.search(r"`|\$\(|<\(|>\(", cmd):
        block("command substitution is not allowed for this agent.")
    if ">" in re.sub(r"[0-9]?>&[0-9]", "", cmd):
        block("output redirection is not allowed for this agent; write files with Write or Edit.")
    for seg in segments(cmd):
        try:
            argv = shlex.split(seg)
        except ValueError:
            block("unparsable command.")
        while argv and re.match(r"^[A-Z_][A-Z0-9_]*=", argv[0]):
            argv = argv[1:]  # VAR=value prefixes such as GOFLAGS=-tags=wardentest
        if not argv:
            continue
        prog, args = argv[0], argv[1:]
        if prog == "cd" and len(args) <= 1:
            continue
        if prog in READ_ONLY:
            continue
        if prog == "find" and not FIND_ACTIONS.intersection(args):
            continue
        if prog == "make" and args and all(a in ("test", "fuzz-short", "rules") for a in args):
            continue
        if prog == "go" and args and args[0] in ("test", "vet", "list", "env", "version"):
            continue
        if prog == "gofmt" and args and args[0] in ("-l", "-d"):
            continue
        if prog == "git" and args and args[0] in ("status", "diff", "log", "show"):
            continue
        if prog == "git" and args and args[0] == "add":
            paths = [a for a in args[1:] if not a.startswith("-")]
            bad = [a for a in paths
                   if not test_path(repo_rel(os.path.normpath(os.path.join(project, a)), project) or "")]
            if paths and not bad and not any(a in ("-A", "--all", "-u", "--update") for a in args[1:]):
                continue
            block("git add is allowed only for named test paths.")
        block(f"'{prog}' is not allowed for this agent (tests and read-only commands only).")


def main() -> None:
    try:
        data = json.load(sys.stdin)
    except json.JSONDecodeError:
        block("unreadable hook input")
    if data.get("agent_type") != AGENT:
        sys.exit(0)
    project = os.environ.get("CLAUDE_PROJECT_DIR") or data.get("cwd") or ""
    tool = data.get("tool_name", "")
    tool_input = data.get("tool_input") or {}
    if tool in ("Edit", "Write", "MultiEdit", "NotebookEdit"):
        check_file(tool_input, project)
    elif tool == "Bash":
        check_bash(tool_input.get("command", ""), project)
    sys.exit(0)


if __name__ == "__main__":
    main()

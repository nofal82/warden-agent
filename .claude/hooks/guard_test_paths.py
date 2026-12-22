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
      go test/vet/list/env/version with allow-listed flags, gofmt -l/-d,
      git status/diff/log/show, git add of test paths); no redirection,
      command substitution, tee, background &, or environment prefix but
      a validated GOFLAGS=-tags=... (Go reviewer round 6 item 24, fix 1).

Paths are handled as / paths: on Windows the allowed-path cases do not
match, so the guard fails closed there (Linux is the target).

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


# Go flags this agent may pass (allow-list, Go reviewer round 6 item 24,
# fix 1). Value flags take "-f=v" or "-f v". Everything else is refused,
# in particular -exec, -toolexec, -vettool, -o, -c, every -*profile,
# -trace, -outputdir, -ldflags, -gcflags, -modfile, -C and -args.
GO_TEST_BOOL = {"v", "race", "short", "failfast", "json", "cover", "benchmem"}
GO_TEST_VALUE = {"run", "skip", "count", "timeout", "fuzz", "fuzztime", "fuzzminimizetime",
                 "parallel", "cpu", "covermode", "coverpkg", "tags", "bench", "benchtime", "shuffle", "list"}
GO_FLAGS = {
    "test": (GO_TEST_BOOL, GO_TEST_VALUE),
    "vet": (set(), {"tags"}),
    "list": ({"json", "m", "deps", "test", "e"}, {"tags", "f"}),
    "env": ({"json"}, set()),
    "version": (set(), set()),
}
TAGS = re.compile(r"^[A-Za-z0-9_.,]+$")
GOFLAGS_ENV = re.compile(r"^GOFLAGS=-tags=[A-Za-z0-9_.,]+$")


def segments(cmd: str):
    """argv of every command in cmd. Quotes are honoured; every shell
    operator (&&, ||, ;, |, a single &, parentheses) and every line break
    separates commands. "2>&1"-style duplications are removed first, so
    their & is not read as a separator."""
    for line in re.sub(r"[0-9]?>&[0-9]", "", cmd).split("\n"):
        lex = shlex.shlex(line, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        try:
            tokens = list(lex)
        except ValueError:
            block("unparsable command.")
        argv = []
        for t in tokens:
            if t and set(t) <= set("&|;()<>"):
                yield argv
                argv = []
            else:
                argv.append(t)
        yield argv


def check_go(args: list) -> None:
    if not args or args[0] not in GO_FLAGS:
        block("only go test, vet, list, env and version are allowed for this agent.")
    sub, rest = args[0], args[1:]
    bools, values = GO_FLAGS[sub]
    i = 0
    while i < len(rest):
        a = rest[i]
        i += 1
        if not a.startswith("-"):
            if sub == "version":
                block("go version takes no arguments here.")
            continue  # a package pattern, or a variable name for go env
        name, eq, val = a.lstrip("-").partition("=")
        if name in bools and not eq:
            continue
        if name in values:
            if not eq:
                if i >= len(rest):
                    block(f"go {sub} -{name} needs a value.")
                val = rest[i]
                i += 1
            if name == "tags" and not TAGS.match(val):
                block("go -tags takes build tag names only.")
            continue
        block(f"go {sub} flag '{a}' is not allowed for this agent.")


def check_bash(cmd: str, project: str) -> None:
    if re.search(r"`|\$\(|<\(|>\(", cmd):
        block("command substitution is not allowed for this agent.")
    if ">" in re.sub(r"[0-9]?>&[0-9]", "", cmd):
        block("output redirection is not allowed for this agent; write files with Write or Edit.")
    for argv in segments(cmd):
        # Only one environment prefix is allowed, GOFLAGS=-tags=<names>;
        # never PATH or any other variable.
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            if not GOFLAGS_ENV.match(argv[0]):
                block("environment prefixes are not allowed for this agent, "
                      "except GOFLAGS=-tags=<build tags>.")
            argv = argv[1:]
        if not argv:
            continue
        prog, args = argv[0], argv[1:]
        if prog == "cd" and len(args) <= 1:
            continue
        if prog in READ_ONLY:
            if prog == "rg" and any(a.startswith(("--pre", "--search-zip", "-z")) for a in args):
                block("rg preprocessors run commands; not allowed for this agent.")
            continue
        if prog == "find" and not FIND_ACTIONS.intersection(args):
            continue
        if prog == "make" and args and all(a in ("test", "fuzz-short", "rules") for a in args):
            continue
        if prog == "go":
            check_go(args)
            continue
        # Every flag must be -l or -d: "gofmt -l -w" would rewrite files.
        if prog == "gofmt" and args and args[0] in ("-l", "-d") and \
                all(a in ("-l", "-d") or not a.startswith("-") for a in args):
            continue
        if prog == "git" and args and args[0] in ("status", "diff", "log", "show"):
            if any(a.startswith(("--output", "--ext-diff", "--textconv")) for a in args):
                block("git options that write files or run drivers are not allowed for this agent.")
            continue
        if prog == "git" and args and args[0] == "add":
            paths = [a for a in args[1:] if not a.startswith("-")]
            bad = [a for a in paths
                   if not test_path(repo_rel(os.path.normpath(os.path.join(project, a)), project) or "")]
            # A pathspec file names paths this check never sees.
            if any(a.startswith(("--pathspec-from-file", "--pathspec-file-nul")) for a in args[1:]):
                block("git add --pathspec-from-file/--pathspec-file-nul are not allowed for this agent.")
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

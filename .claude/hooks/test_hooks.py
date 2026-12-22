#!/usr/bin/env python3
"""Self-test for the Claude Code guard hooks. Run with `make hooks-test`.

Each case feeds a hook the JSON Claude Code would send and checks the exit
code: 0 = allowed, 2 = blocked. Run in a throwaway git repo so branch checks
are realistic.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
FAKE_KEY = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIfake\n"
SHELL_GO = 'package x\nimport "os/exec"\nfunc f() { exec.Command("' + 'sh", "-c", "id") }\n'
EXEC_GO = 'package x\nimport "os/exec"\nfunc f() { exec.Command("/usr/bin/systemctl", "restart", "nginx") }\n'
EXEC_CONST_GO = ('package x\nimport "os/exec"\nconst SystemctlPath = "/usr/bin/systemctl"\n'
                 'func f(ctx context.Context) { exec.CommandContext(ctx, SystemctlPath, "restart", "nginx") }\n')
# Round 6 item 24: "os/exec" and exec programs built from fragments. Each
# entry is Go source the hook must refuse in any .go file.
Q = '"'
FRAGMENT_GO = [
    ("import path concatenated", "package x\nvar p = " + Q + "os/" + Q + " + " + Q + "exec" + Q + "\n"),
    ("import path split over lines", "package x\nvar p = " + Q + "os/" + Q + " +\n\t" + Q + "exec" + Q + "\n"),
    ("import path in three pieces", "package x\nvar p = " + Q + "o" + Q + " + " + Q + "s/ex" + Q + " + " + Q + "ec" + Q + "\n"),
    ("import path by Sprintf verb", "package x\nvar p = fmt.Sprintf(" + Q + "os/%s" + Q + ", " + Q + "exec" + Q + ")\n"),
    ("import path by Sprintf parts", "package x\nvar p = fmt.Sprintf(" + Q + "%s/%s" + Q + ", " + Q + "os" + Q + ", " + Q + "exec" + Q + ")\n"),
    ("import path as rune slice", "package x\nvar p = string([]byte{'o', 's', '/', 'e', 'x', 'e', 'c'})\n"),
    ("import path as byte numbers", "package x\nvar p = string([]byte{111, 115, 47, 101, 120, 101, 99})\n"),
    ("program concatenated", "package x\nfunc f() { exec.Command(" + Q + "s" + Q + " + " + Q + "h" + Q + ") }\n"),
    ("program by Sprintf", "package x\nfunc f() { exec.Command(fmt.Sprintf(" + Q + "%sh" + Q + ", " + Q + "s" + Q + ")) }\n"),
    ("program as byte slice over lines", "package x\nfunc f(ctx context.Context) {\n\texec.CommandContext(ctx,\n\t\tstring([]byte{115, 104}))\n}\n"),
    ("program by filepath.Join", "package x\nfunc f() { exec.Command(filepath.Join(dir, name)) }\n"),
    ("concatenated argument in an exec call", "package x\nfunc f() { exec.Command(SystemctlPath, " + Q + "re" + Q + " + verb) }\n"),
    # Round 6 item 24, fix 2: used as a value, and the Cmd type.
    ("Command as a value", "package x\nfunc f() { run := exec.Command; run(" + Q + "/bin/sh" + Q + ").Output() }\n"),
    ("CommandContext as a value", "package x\nvar start = exec.CommandContext\n"),
    ("Cmd type alias", "package x\ntype C = exec.Cmd\n"),
    ("Cmd parameter", "package x\nfunc f(c *exec.Cmd) error { return c.Run() }\n"),
]


def run(hook, payload, project, env_extra=None):
    env = dict(os.environ, CLAUDE_PROJECT_DIR=project)
    env.pop("WARDEN_ALLOW_GUARDRAIL_EDITS", None)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        [sys.executable, os.path.join(HERE, hook)],
        input=json.dumps(payload), capture_output=True, text=True, env=env,
    )
    return proc.returncode


def main() -> int:
    policy = json.load(open(os.path.join(HERE, "policy.json")))
    allowed = policy.get("exec_allowed_paths", [])
    exec_ok_file = allowed[0].replace("*", "run.go") if allowed else None

    failures = 0
    with tempfile.TemporaryDirectory() as repo:
        def git(*a):
            subprocess.run(["git", "-C", repo, *a], check=True, capture_output=True)
        git("init", "-q", "-b", "main")
        git("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "init")

        def edit(rel, content, tool="Write"):
            key = "content" if tool == "Write" else "new_string"
            return {"tool_name": tool, "cwd": repo,
                    "tool_input": {"file_path": os.path.join(repo, rel), key: content}}

        def bash(cmd):
            return {"tool_name": "Bash", "cwd": repo, "tool_input": {"command": cmd}}

        cases = [
            # (description, hook, payload, expected exit, extra env)
            ("edit on main is blocked", "guard_branch.py", edit("a.go", "package a"), 2, None),
            ("commit on main is blocked", "guard_branch.py", bash("git commit -m x"), 2, None),
            ("creating branch named *commit* on main is allowed", "guard_branch.py", bash("git switch -c 12-commit-signing"), 0, None),
            ("creating branch named *push* on main is allowed", "guard_branch.py", bash("git checkout -b 7-push-metrics"), 0, None),
            ("pull on main is allowed", "guard_branch.py", bash("git switch main && git pull --ff-only"), 0, None),
        ]
        for desc, hook, payload, want, extra in cases:
            failures += check(desc, run(hook, payload, repo, extra), want)

        git("switch", "-q", "-c", "1-test")
        cases = [
            ("edit on a feature branch is allowed", "guard_branch.py", edit("a.go", "package a"), 0, None),
            ("commit on a feature branch is allowed", "guard_branch.py", bash("git add . && git commit -m 'feat: x'"), 0, None),
            ("commit -n is blocked", "guard_branch.py", bash("git commit -n -m x"), 2, None),
            ("--no-verify is blocked", "guard_branch.py", bash("git commit --no-verify -m x"), 2, None),
            ("push to main is blocked", "guard_branch.py", bash("git push origin main"), 2, None),
            ("refspec push to main is blocked", "guard_branch.py", bash("git push origin HEAD:main"), 2, None),
            ("force push is blocked", "guard_branch.py", bash("git push --force origin 1-test"), 2, None),
            ("+refspec force push is blocked", "guard_branch.py", bash("git push origin +1-test"), 2, None),
            ("normal push of branch is allowed", "guard_branch.py", bash("git push -u origin 1-test"), 0, None),
            ("chained push to main is blocked", "guard_branch.py", bash("make test && git push origin main"), 2, None),
            ("push to main on a new line is blocked", "guard_branch.py", bash("git status\ngit push origin main"), 2, None),
            ("refs/heads/main destination is blocked", "guard_branch.py", bash("git push origin feat:refs/heads/main"), 2, None),
            ("-uf force push is blocked", "guard_branch.py", bash("git push -uf origin 1-test"), 2, None),
            ("branch delete push is blocked", "guard_branch.py", bash("git push origin :old-branch"), 2, None),
            ("commit message with -n is allowed", "guard_branch.py", bash('git commit -m "Add -n dry-run flag"'), 0, None),
            ("commit message mentioning push to main is allowed", "guard_branch.py",
             bash("git commit -m \"$(cat <<'EOF'\nfeat: refuse pushes\n\ngit push origin main is refused by policy\nEOF\n)\""), 0, None),
            ("quoted multi-line message is allowed", "guard_branch.py",
             bash('git commit -m "line one\ngit push --force origin main"'), 0, None),
            ("git log -n is allowed", "guard_branch.py", bash("git log -n 5 --oneline"), 0, None),
            ("commit -am is allowed", "guard_branch.py", bash("git commit -am 'fix: x'"), 0, None),
            ("commit -uno is allowed", "guard_branch.py", bash("git commit -uno -m 'fix: x'"), 0, None),
            ("env git push --force is blocked", "guard_branch.py", bash("env git push --force origin 1-test"), 2, None),
            ("core.hooksPath override is blocked", "guard_branch.py", bash("git -c core.hooksPath=/dev/null commit -m x"), 2, None),
            ("shell in Go is blocked", "guard_code.py", edit("internal/x/x.go", SHELL_GO), 2, None),
            ("shell in Go via Edit is blocked", "guard_code.py", edit("internal/x/x.go", SHELL_GO, "Edit"), 2, None),
            ("private key is blocked", "guard_code.py", edit("testdata/k.txt", FAKE_KEY), 2, None),
            ("os/exec outside allowed path is blocked", "guard_code.py", edit("internal/agent/run.go", EXEC_GO), 2, None),
            ("CLAUDE.md edit is blocked", "guard_code.py", edit("CLAUDE.md", "x"), 2, None),
            ("hook edit is blocked", "guard_code.py", edit(".claude/hooks/guard_code.py", "x"), 2, None),
            ("workflow edit is blocked", "guard_code.py", edit(".github/workflows/ci.yml", "x"), 2, None),
            ("Makefile edit is blocked", "guard_code.py", edit("Makefile", "x"), 2, None),
            ("subagent edit is blocked", "guard_code.py", edit(".claude/agents/security-reviewer.md", "x"), 2, None),
            ("ForkExec in Go is blocked", "guard_code.py", edit("internal/x/y.go", "package x\nfunc f() { syscall.ForkExec(p, a, nil) }\n"), 2, None),
            ("guardrail edit allowed with override", "guard_code.py", edit("CLAUDE.md", "x"), 0, {"WARDEN_ALLOW_GUARDRAIL_EDITS": "1"}),
            ("edit outside the repo is blocked", "guard_code.py",
             {"tool_name": "Write", "cwd": repo, "tool_input": {"file_path": "/etc/passwd", "content": "x"}}, 2, None),
            ("normal Go edit is allowed", "guard_code.py", edit("internal/agent/run.go", "package agent\n"), 0, None),
            ("fake secret string is allowed", "guard_code.py", edit("x_test.go", 'const s = "FAKE-SECRET-123"'), 0, None),
            ("injection string as test data is allowed", "guard_code.py", edit("x_test.go", 'var bad = "; sh -c id"'), 0, None),
            ("chaos then exec failed is allowed", "guard_code.py",
             edit("internal/x/x.go", 'package x\nfunc f() { fmt.Println("chaos", "exec failed") }\n'), 0, None),
            ("os/signal import is allowed", "guard_code.py", edit("internal/x/x.go", 'package x\nimport "os/signal"\n'), 0, None),
            ("exec error text concatenation is allowed", "guard_code.py",
             edit("internal/x/x.go", 'package x\nvar s = "exec: " + err.Error()\n'), 0, None),
        ]
        for name, src in FRAGMENT_GO:
            for path in ("internal/x/frag.go", "internal/x/frag_test.go", exec_ok_file or "internal/executor/primitives/run.go"):
                cases.append((f"{name} is blocked in {path}", "guard_code.py", edit(path, src), 2, None))
            cases.append((f"{name} is blocked via Edit", "guard_code.py", edit("internal/x/frag.go", src, "Edit"), 2, None))
        if exec_ok_file:
            cases.append(("os/exec with a constant program in allowed path is allowed", "guard_code.py",
                          edit(exec_ok_file, EXEC_CONST_GO), 0, None))
            cases.append(("literal exec program in allowed path is blocked", "guard_code.py", edit(exec_ok_file, EXEC_GO), 2, None))
            wt = os.path.join(repo, ".claude", "worktrees", "wt1", exec_ok_file)
            cases.append(("os/exec in allowed path inside a worktree is allowed", "guard_code.py",
                          {"tool_name": "Write", "cwd": repo, "tool_input": {"file_path": wt, "content": EXEC_CONST_GO}}, 0, None))
        for desc, hook, payload, want, extra in cases:
            failures += check(desc, run(hook, payload, repo, extra), want)

        # Round 6 item 24 (c): the attack-test-writer subagent writes tests only.
        def as_agent(payload, agent="attack-test-writer"):
            return dict(payload, agent_type=agent, agent_id="a1")

        os.makedirs(os.path.join(repo, "internal", "x", "testdata"), exist_ok=True)
        with open(os.path.join(repo, "internal", "x", "prod.go"), "w", encoding="utf-8") as fh:
            fh.write("package x\n")
        os.symlink(os.path.join(repo, "internal", "x", "prod.go"), os.path.join(repo, "internal", "x", "link_test.go"))
        os.symlink(os.path.join(repo, ".claude"), os.path.join(repo, "internal", "x", "testdata", "claude"))
        tp = "guard_test_paths.py"
        tmp_report = "/tmp/attack-test-writer-report-79.md"
        cases = [
            ("agent: _test.go is allowed", tp, as_agent(edit("internal/x/x_test.go", "package x")), 0, None),
            ("agent: testdata file is allowed", tp, as_agent(edit("internal/x/testdata/case.txt", "x")), 0, None),
            ("agent: fuzz corpus is allowed", tp, as_agent(edit("internal/x/testdata/fuzz/FuzzX/seed1", "go test fuzz v1")), 0, None),
            ("agent: own report in /tmp is allowed", tp,
             as_agent({"tool_name": "Write", "cwd": repo, "tool_input": {"file_path": tmp_report, "content": "x"}}), 0, None),
            ("agent: production .go is blocked", tp, as_agent(edit("internal/x/prod.go", "package x")), 2, None),
            ("agent: production .go via Edit is blocked", tp, as_agent(edit("internal/x/prod.go", "x", "Edit")), 2, None),
            ("agent: go.mod is blocked", tp, as_agent(edit("go.mod", "module x")), 2, None),
            ("agent: .claude test-named file is blocked", tp, as_agent(edit(".claude/hooks/x_test.go", "x")), 2, None),
            ("agent: .github test file is blocked", tp, as_agent(edit(".github/scripts/execcheck/main_test.go", "x")), 2, None),
            ("agent: .github testdata is blocked", tp, as_agent(edit(".github/scripts/execcheck/testdata/bad/x.src", "x")), 2, None),
            ("agent: policy.json is blocked", tp, as_agent(edit(".claude/hooks/policy.json", "{}")), 2, None),
            ("agent: policy.json under testdata is blocked", tp, as_agent(edit("internal/x/testdata/policy.json", "{}")), 2, None),
            ("agent: CLAUDE.md is blocked", tp, as_agent(edit("CLAUDE.md", "x")), 2, None),
            ("agent: Makefile is blocked", tp, as_agent(edit("Makefile", "x")), 2, None),
            ("agent: ../ out of testdata is blocked", tp, as_agent(edit("internal/x/testdata/../prod.go", "x")), 2, None),
            ("agent: symlink named _test.go to production is blocked", tp, as_agent(edit("internal/x/link_test.go", "x")), 2, None),
            ("agent: testdata symlink into .claude is blocked", tp,
             as_agent(edit("internal/x/testdata/claude/hooks/policy.json", "{}")), 2, None),
            ("agent: file outside the repo is blocked", tp,
             as_agent({"tool_name": "Write", "cwd": repo, "tool_input": {"file_path": "/etc/x_test.go", "content": "x"}}), 2, None),
            ("agent: other /tmp file is blocked", tp,
             as_agent({"tool_name": "Write", "cwd": repo, "tool_input": {"file_path": "/tmp/x_test.go", "content": "x"}}), 2, None),
            ("agent: make test is allowed", tp, as_agent(bash("make test")), 0, None),
            ("agent: go test with env and 2>&1 is allowed", tp,
             as_agent(bash("GOFLAGS=-tags=wardentest go test ./internal/x/ -run TestX 2>&1 | tail -20")), 0, None),
            ("agent: git add of test paths is allowed", tp, as_agent(bash("git add internal/x/x_test.go internal/x/testdata/case.txt")), 0, None),
            ("agent: git add -A is blocked", tp, as_agent(bash("git add -A")), 2, None),
            ("agent: git add of production is blocked", tp, as_agent(bash("git add internal/x/prod.go")), 2, None),
            ("agent: redirect into production is blocked", tp, as_agent(bash("cat a > internal/x/prod.go")), 2, None),
            ("agent: &> redirect is blocked", tp, as_agent(bash("go test ./... &> internal/x/prod.go")), 2, None),
            ("agent: tee is blocked", tp, as_agent(bash("echo x | tee internal/x/prod.go")), 2, None),
            ("agent: sed -i is blocked", tp, as_agent(bash("sed -i s/a/b/ internal/x/prod.go")), 2, None),
            ("agent: cp is blocked", tp, as_agent(bash("cp a_test.go internal/x/prod.go")), 2, None),
            ("agent: python is blocked", tp, as_agent(bash("python3 -c 'open(1)'")), 2, None),
            ("agent: command substitution is blocked", tp, as_agent(bash("ls $(touch x)")), 2, None),
            ("agent: find -delete is blocked", tp, as_agent(bash("find . -name x -delete")), 2, None),
            ("agent: gofmt -w is blocked", tp, as_agent(bash("gofmt -w internal/x/prod.go")), 2, None),
            ("agent: git commit is blocked", tp, as_agent(bash("git commit -m x")), 2, None),
            # Go reviewer round 6 item 24, fix 1: one case per way around.
            ("agent: single & then touch is blocked", tp, as_agent(bash("go version & touch x")), 2, None),
            ("agent: single & then rm is blocked", tp, as_agent(bash("go test ./... & rm -rf /tmp/foo")), 2, None),
            ("agent: trailing & then a command is blocked", tp, as_agent(bash("make test &\ntouch x")), 2, None),
            ("agent: GOFLAGS=-toolexec prefix is blocked", tp, as_agent(bash("GOFLAGS=-toolexec=sh make test")), 2, None),
            ("agent: GOFLAGS with -tags and more is blocked", tp,
             as_agent(bash("GOFLAGS='-tags=wardentest -toolexec=sh' go test ./...")), 2, None),
            ("agent: PATH prefix is blocked", tp, as_agent(bash("PATH=/tmp/evil:$PATH go test ./...")), 2, None),
            ("agent: other env prefix is blocked", tp, as_agent(bash("CGO_ENABLED=1 go test ./...")), 2, None),
            ("agent: lowercase env prefix is blocked", tp, as_agent(bash("gopath=/tmp go test ./...")), 2, None),
            ("agent: go test -toolexec is blocked", tp, as_agent(bash("go test -toolexec=sh ./...")), 2, None),
            ("agent: go test -exec is blocked", tp, as_agent(bash("go test -exec sh ./...")), 2, None),
            ("agent: go test -o is blocked", tp, as_agent(bash("go test -o /tmp/x ./internal/x")), 2, None),
            ("agent: go test -c is blocked", tp, as_agent(bash("go test -c ./internal/x")), 2, None),
            ("agent: go test -coverprofile is blocked", tp,
             as_agent(bash("go test -coverprofile=.claude/hooks/policy.json ./internal/x")), 2, None),
            ("agent: go test -cpuprofile is blocked", tp, as_agent(bash("go test -cpuprofile cpu.out ./internal/x")), 2, None),
            ("agent: go test -memprofile is blocked", tp, as_agent(bash("go test -memprofile=m.out ./internal/x")), 2, None),
            ("agent: go test -blockprofile is blocked", tp, as_agent(bash("go test -blockprofile=b.out ./internal/x")), 2, None),
            ("agent: go test -mutexprofile is blocked", tp, as_agent(bash("go test -mutexprofile=m.out ./internal/x")), 2, None),
            ("agent: go test -trace is blocked", tp, as_agent(bash("go test -trace=t.out ./internal/x")), 2, None),
            ("agent: go test -outputdir is blocked", tp, as_agent(bash("go test -outputdir=/tmp ./internal/x")), 2, None),
            ("agent: go test -ldflags is blocked", tp, as_agent(bash("go test -ldflags=-X=a.b=c ./internal/x")), 2, None),
            ("agent: go test -gcflags is blocked", tp, as_agent(bash("go test -gcflags=all=-N ./internal/x")), 2, None),
            ("agent: go test -args is blocked", tp, as_agent(bash("go test ./internal/x -args -x")), 2, None),
            ("agent: go test --toolexec is blocked", tp, as_agent(bash("go test --toolexec=sh ./...")), 2, None),
            ("agent: go test -tags with a flag inside is blocked", tp, as_agent(bash("go test -tags=x,-toolexec ./...")), 2, None),
            ("agent: go vet -vettool is blocked", tp, as_agent(bash("go vet -vettool=/tmp/x ./...")), 2, None),
            ("agent: go list -toolexec is blocked", tp, as_agent(bash("go list -toolexec=sh ./...")), 2, None),
            ("agent: go env -w is blocked", tp, as_agent(bash("go env -w GOFLAGS=-toolexec=sh")), 2, None),
            ("agent: go env -u is blocked", tp, as_agent(bash("go env -u GOFLAGS")), 2, None),
            ("agent: go build is blocked", tp, as_agent(bash("go build ./...")), 2, None),
            ("agent: go run is blocked", tp, as_agent(bash("go run ./cmd/x")), 2, None),
            ("agent: make with a variable is blocked", tp, as_agent(bash("make test GOFLAGS=-toolexec=sh")), 2, None),
            ("agent: git diff --output is blocked", tp, as_agent(bash("git diff --output=internal/x/prod.go")), 2, None),
            ("agent: git diff --ext-diff is blocked", tp, as_agent(bash("git diff --ext-diff")), 2, None),
            ("agent: rg --pre is blocked", tp, as_agent(bash("rg --pre sh x")), 2, None),
            # Go reviewer, #128 re-review: gofmt flags and git add pathspec files.
            ("agent: gofmt -l -w is blocked", tp, as_agent(bash("gofmt -l -w internal/x/prod.go")), 2, None),
            ("agent: gofmt -d -w is blocked", tp, as_agent(bash("gofmt -d -w internal/x/prod.go")), 2, None),
            ("agent: gofmt -l internal/x/x.go is allowed", tp, as_agent(bash("gofmt -l internal/x/x.go")), 0, None),
            ("agent: git add --pathspec-from-file is blocked", tp,
             as_agent(bash("git add --pathspec-from-file=internal/x/testdata/list.txt")), 2, None),
            ("agent: git add --pathspec-from-file with a test path is blocked", tp,
             as_agent(bash("git add --pathspec-from-file internal/x/testdata/list.txt internal/x/x_test.go")), 2, None),
            ("agent: git add --pathspec-file-nul is blocked", tp,
             as_agent(bash("git add --pathspec-from-file=internal/x/testdata/l --pathspec-file-nul internal/x/x_test.go")), 2, None),
            ("agent: GOFLAGS=-tags go test 2>&1 | tail is allowed", tp,
             as_agent(bash("GOFLAGS=-tags=wardentest go test ./internal/x/ -run TestX -count=1 2>&1 | tail -20")), 0, None),
            ("agent: go test with allowed flags is allowed", tp,
             as_agent(bash("go test -race -v -run 'TestA|TestB' -count 3 -timeout=2m -tags wardentest ./internal/x/...")), 0, None),
            ("agent: go test -fuzz is allowed", tp,
             as_agent(bash("go test -run=^$ -fuzz=FuzzX -fuzztime=10s ./internal/x")), 0, None),
            ("agent: go vet -tags is allowed", tp, as_agent(bash("go vet -tags=wardentest ./internal/x")), 0, None),
            ("agent: go env GOFLAGS is allowed", tp, as_agent(bash("go env GOFLAGS")), 0, None),
            ("agent: go version is allowed", tp, as_agent(bash("go version")), 0, None),
            ("other agent: production .go is left to other hooks", tp, as_agent(edit("internal/x/prod.go", "x"), "security-reviewer"), 0, None),
            ("main thread: production .go is left to other hooks", tp, edit("internal/x/prod.go", "x"), 0, None),
        ]
        for desc, hook, payload, want, extra in cases:
            failures += check(desc, run(hook, payload, repo, extra), want)

        # A second repository still on main: -C must be judged by ITS branch.
        with tempfile.TemporaryDirectory() as other:
            subprocess.run(["git", "-C", other, "init", "-q", "-b", "main"], check=True)
            subprocess.run(["git", "-C", other, "-c", "user.email=t@t", "-c", "user.name=t",
                            "commit", "-q", "--allow-empty", "-m", "init"], check=True)
            failures += check("git -C <repo on main> commit is blocked",
                              run("guard_branch.py", bash(f"git -C {other} commit -m x"), repo), 2)
            failures += check("cd <repo on main> && git commit is blocked",
                              run("guard_branch.py", bash(f"cd {other} && git commit -m x"), repo), 2)
            home = os.path.expanduser("~")
            if other.startswith(home + os.sep):
                failures += check("git -C ~/<repo on main> commit is blocked",
                                  run("guard_branch.py", bash("git -C ~" + other[len(home):] + " commit -m x"), repo), 2)
            failures += check("editing a file in a repo on main is blocked",
                              run("guard_branch.py", {"tool_name": "Write", "cwd": repo,
                                  "tool_input": {"file_path": os.path.join(other, "x.go"), "content": "x"}}, repo), 2)

    print(f"\n{'FAIL' if failures else 'OK'}: {failures} failing hook test(s)")
    return 1 if failures else 0


def check(desc, got, want):
    ok = got == want
    print(f"{'PASS' if ok else 'FAIL'}  {desc} (exit {got}, want {want})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

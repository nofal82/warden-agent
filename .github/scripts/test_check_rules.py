#!/usr/bin/env python3
"""Regression tests for check_rules.py (Go reviewer round 6, item 24).

"os/exec" and exec programs built from fragments must be refused in every
Go file, the plain import must still be judged by its path, and ordinary
code that merely mentions the words must pass. The cases are the same as
the hook's (.claude/hooks/test_hooks.py), so a hook miss can never merge.
Run with `make rules`.
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check_rules  # noqa: E402

Q = '"'
ALLOWED = ["internal/executor/primitives/*"]
FRAGMENTS = [
    ("import path concatenated", "var p = " + Q + "os/" + Q + " + " + Q + "exec" + Q),
    ("import path split over lines", "var p = " + Q + "os/" + Q + " +\n\t" + Q + "exec" + Q),
    ("import path in three pieces", "var p = " + Q + "o" + Q + " + " + Q + "s/ex" + Q + " + " + Q + "ec" + Q),
    ("import path by Sprintf verb", "var p = fmt.Sprintf(" + Q + "os/%s" + Q + ", " + Q + "exec" + Q + ")"),
    ("import path by Sprintf parts", "var p = fmt.Sprintf(" + Q + "%s/%s" + Q + ", " + Q + "os" + Q + ", " + Q + "exec" + Q + ")"),
    ("import path with a format verb inside", "var p = fmt.Sprintf(" + Q + "os/e%sxec" + Q + ", " + Q + Q + ")"),
    ("import path as rune slice", "var p = string([]byte{'o', 's', '/', 'e', 'x', 'e', 'c'})"),
    ("import path as byte numbers", "var p = string([]byte{111, 115, 47, 101, 120, 101, 99})"),
    ("import path as hex byte numbers", "var p = string([]byte{0x6f, 0x73, 0x2f, 0x65, 0x78, 0x65, 0x63})"),
    ("import path as rune slice over lines", "var p = string([]rune{'o', 's', '/',\n\t'e', 'x', 'e', 'c'})"),
    ("program concatenated", "func f() { exec.Command(" + Q + "s" + Q + " + " + Q + "h" + Q + ") }"),
    ("program as literal", "func f() { exec.Command(" + Q + "/usr/bin/systemctl" + Q + ") }"),
    ("program by Sprintf", "func f() { exec.Command(fmt.Sprintf(" + Q + "%sh" + Q + ", " + Q + "s" + Q + ")) }"),
    ("program as byte slice over lines", "func f(ctx context.Context) {\n\texec.CommandContext(ctx,\n\t\tstring([]byte{115, 104}))\n}"),
    ("program by filepath.Join", "func f() { exec.Command(filepath.Join(dir, name)) }"),
    ("program by strings.Join", "func f() { exec.Command(strings.Join(parts, " + Q + Q + ")) }"),
    ("concatenated argument", "func f() { exec.Command(SystemctlPath, " + Q + "re" + Q + " + verb) }"),
    # Round 6 item 24, fix 2: used as a value, and the Cmd type.
    ("Command as a value", "func f() { run := exec.Command; run(" + Q + "/bin/sh" + Q + ").Output() }"),
    ("CommandContext as a value", "var start = exec.CommandContext"),
    ("Command in parentheses", "func f() { (exec.Command)(SystemctlPath) }"),
    ("Cmd type alias", "type C = exec.Cmd"),
    ("Cmd literal", "var c = &exec.Cmd{Path: p}"),
    ("Cmd parameter", "func f(c *exec.Cmd) error { return c.Run() }"),
]
CLEAN = [
    ("chaos then exec failed", "func f() { fmt.Println(" + Q + "chaos" + Q + ", " + Q + "exec failed" + Q + ") }"),
    ("os/signal import", "import " + Q + "os/signal" + Q),
    ("exec error text", "var s = " + Q + "exec: " + Q + " + err.Error()"),
    ("os and exec far apart", "var a = " + Q + "os" + Q + "\n\nfunc g() {}\n\nvar b = " + Q + "exec" + Q),
    ("constant program", "func f(ctx context.Context) { exec.CommandContext(ctx, SystemctlPath, " + Q + "show" + Q + ") }"),
    ("receiver path", "func (b Binary) f(ctx context.Context) { exec.CommandContext(ctx, b.Path, args...) }"),
]
PATHS = ["internal/agent/frag.go", "internal/agent/frag_test.go", "internal/executor/primitives/frag.go"]


def go(body: str) -> str:
    return "package x\n\n" + body + "\n"


def main() -> int:
    failures = 0

    def check(desc, ok):
        nonlocal failures
        print(f"{'PASS' if ok else 'FAIL'}  {desc}")
        failures += 0 if ok else 1

    for name, body in FRAGMENTS:
        for path in PATHS:
            check(f"{name} is refused in {path}", bool(check_rules.scan(path, go(body), ALLOWED)))
    for name, body in CLEAN:
        check(f"{name} passes", not check_rules.scan("internal/executor/primitives/ok.go", go(body), ALLOWED))
    check("plain import in primitives passes",
          not check_rules.scan("internal/executor/primitives/ok.go", go("import " + Q + "os/exec" + Q), ALLOWED))
    check("plain import outside primitives is refused",
          bool(check_rules.scan("internal/agent/x.go", go("import " + Q + "os/exec" + Q), ALLOWED)))
    check("execcheck's exemption covers only the fragment rule",
          bool(check_rules.scan(".github/scripts/execcheck/main.go",
                                go("func f() { exec.Command(" + Q + "s" + Q + " + " + Q + "h" + Q + ") }"), ALLOWED)))
    check("fragments in a non-Go testdata file pass",
          not check_rules.scan("internal/x/testdata/n.txt", FRAGMENTS[0][1], ALLOWED))

    # End to end: the script itself fails on a planted file in a git repo.
    repo = tempfile.mkdtemp()
    try:
        os.makedirs(os.path.join(repo, ".claude", "hooks"))
        os.makedirs(os.path.join(repo, ".github", "scripts"))
        os.makedirs(os.path.join(repo, "internal", "agent"))
        shutil.copy(os.path.join(HERE, "check_rules.py"), os.path.join(repo, ".github", "scripts"))
        hooks = os.path.join(HERE, "..", "..", ".claude", "hooks")
        for f in ("exec_rules.py", "policy.json"):
            shutil.copy(os.path.join(hooks, f), os.path.join(repo, ".claude", "hooks"))
        with open(os.path.join(repo, "internal", "agent", "plant.go"), "w", encoding="utf-8") as fh:
            fh.write(go(FRAGMENTS[1][1]))
        subprocess.run(["git", "-C", repo, "init", "-q"], check=True)
        proc = subprocess.run([sys.executable, ".github/scripts/check_rules.py"], cwd=repo,
                              capture_output=True, text=True)
        check("check_rules.py exits 1 on a planted fragment file",
              proc.returncode == 1 and "builds \"os/exec\" from fragments" in proc.stdout)
    finally:
        shutil.rmtree(repo)

    print(f"\n{'FAIL' if failures else 'OK'}: {failures} failing rule test(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

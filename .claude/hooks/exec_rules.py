"""Shared text rules for "os/exec" and exec.Command (Go reviewer round 6,
item 24: the guard-hook incident hardening).

Used by .claude/hooks/guard_code.py (Edit/Write hook) and by
.github/scripts/check_rules.py (CI), so both deny the same things:

  * "os/exec" built from fragments: concatenated literals ("os/" + "exec",
    across lines too), fmt.Sprintf pieces ("os/%s", "exec" or "%s/%s",
    "os", "exec"), and byte or rune slices ([]byte{'o', 's', ...} or
    []byte{111, 115, ...});
  * exec.Command / exec.CommandContext used as a value (not followed by
    a call), and any mention of exec.Cmd (round 6 item 24, fix 2);
  * an exec.Command / exec.CommandContext program argument that is a
    literal or is built at run time (concatenation, Sprintf, string(...),
    a byte or rune slice, strings./path./filepath. helpers), and any "+"
    inside the call.

These are text heuristics for a hook that sees one edit at a time; the CI
AST check (.github/scripts/execcheck) is the authoritative rule for the
program argument.
"""
import re

TARGET = "os/exec"

# Go string literals (interpreted and raw) and rune literals.
_LIT = re.compile(r'"(?:[^"\\\n]|\\.)*"|`[^`]*`|\'(?:[^\'\\\n]|\\.)+\'')
# A []byte{...} or []rune{...} composite of numbers and rune literals.
_SLICE = re.compile(r"\[\](?:byte|rune|uint8|int32)\s*\{([^{}]*)\}")
_VERB = re.compile(r"%[-+# 0-9.*]*[a-zA-Z%]")
_ESC = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
_EXEC_CALL = re.compile(r"\bexec\.(Command|CommandContext)\s*\(")
# Round 6 item 24, fix 2: exec.Command(Context) as a value, and exec.Cmd.
_EXEC_VALUE = re.compile(r"\bexec\.(Command|CommandContext)\b(?!\s*\()")
_EXEC_CMD = re.compile(r"\bexec\.Cmd\b")
_BUILT = re.compile(r"\+|\bfmt\.Sprint|\bstring\s*\(|\[\](byte|rune|uint8|int32)|\bstrings\.|\bpath\.|\bfilepath\.|\bbytes\.")


def _unquote(tok: str) -> str:
    if tok.startswith("`"):
        return tok[1:-1]
    body, out, i = tok[1:-1], [], 0
    while i < len(body):
        c = body[i]
        if c != "\\" or i + 1 == len(body):
            out.append(c)
            i += 1
            continue
        n = body[i + 1]
        if n == "x" and i + 3 < len(body) + 1:
            try:
                out.append(chr(int(body[i + 2:i + 4], 16)))
                i += 4
                continue
            except ValueError:
                pass
        if n in "uU":
            width = 4 if n == "u" else 8
            try:
                out.append(chr(int(body[i + 2:i + 2 + width], 16)))
                i += 2 + width
                continue
            except ValueError:
                pass
        if n.isdigit() and n != "0" or (n == "0" and body[i + 2:i + 3].isdigit()):
            try:
                out.append(chr(int(body[i + 1:i + 4], 8)))
                i += 4
                continue
            except ValueError:
                pass
        out.append(_ESC.get(n, n))
        i += 2
    return "".join(out)


def _slice_value(items: str) -> str:
    out = []
    for part in items.split(","):
        part = part.strip()
        if not part:
            continue
        if part.startswith("'"):
            out.append(_unquote(part))
            continue
        try:
            out.append(chr(int(part, 0)))
        except ValueError:
            return ""  # not a constant slice
    return "".join(out)


def _tokens(text: str):
    """Literal values with their spans, byte/rune slices as one token."""
    toks = []
    slices = [(m.start(), m.end(), _slice_value(m.group(1))) for m in _SLICE.finditer(text)]
    for s, e, v in slices:
        toks.append((s, e, v))
    for m in _LIT.finditer(text):
        if any(s <= m.start() < e for s, e, _ in slices):
            continue
        toks.append((m.start(), m.end(), _unquote(m.group(0))))
    toks.sort()
    return toks


def _groups(text: str):
    """Runs of literals in one expression: nothing but operators, commas,
    calls and single line breaks between them."""
    group, last_end = [], None
    for s, e, v in _tokens(text):
        gap = text[last_end:s] if last_end is not None else ""
        if group and (len(gap) > 120 or ";" in gap or "\n\n" in gap or "{" in gap or "}" in gap):
            yield group
            group = []
        group.append(v)
        last_end = e
    if group:
        yield group


def fragment_exec(text: str) -> bool:
    """True if "os/exec" is spelled out of fragments (or formats)."""
    if any(TARGET in _slice_value(m.group(1)) for m in _SLICE.finditer(text)):
        return True  # a byte or rune slice is a fragment build by itself
    for group in _groups(text):
        # A plain "os/exec" literal is the import rule's business, not a
        # fragment: leave it out of the joined text.
        vals = [_VERB.sub("", v) for v in group if TARGET not in v]
        if len(vals) > 1 and TARGET in "".join(vals):
            return True
        for i, v in enumerate(vals):
            if v.strip("/") == "os" and any(w.lstrip("/").startswith("exec") for w in vals[i + 1:]):
                return True
            if v.rstrip("/").endswith("os") and v.endswith("/") and any(w.startswith("exec") for w in vals[i + 1:]):
                return True
        if any(TARGET not in v and TARGET in _VERB.sub("", v) for v in group):
            return True  # "os/e%sxec"-style format pieces
    return False


def _call_args(text: str, open_paren: int) -> str:
    depth, i = 0, open_paren
    while i < len(text):
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1:i]
        elif c in "\"'`":
            m = _LIT.match(text, i)
            if m:
                i = m.end()
                continue
        i += 1
    return text[open_paren + 1:]


def _split_args(args: str):
    parts, depth, cur, i = [], 0, [], 0
    while i < len(args):
        c = args[i]
        if c in "\"'`":
            m = _LIT.match(args, i)
            if m:
                cur.append(m.group(0))
                i = m.end()
                continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    parts.append("".join(cur))
    return [p.strip() for p in parts]


def exec_program_problems(text: str):
    """Problems in exec.Command(Context) calls: a literal or run-time built
    program argument, or any concatenation in the call."""
    out = []
    for m in _EXEC_CALL.finditer(text):
        args = _call_args(text, m.end() - 1)
        parts = _split_args(args)
        prog = parts[1] if m.group(1) == "CommandContext" and len(parts) > 1 else parts[0]
        line = text.count("\n", 0, m.start()) + 1
        if _LIT.search(prog):
            out.append((line, "exec program is a literal, not an allow-listed constant"))
        elif _BUILT.search(prog):
            out.append((line, "exec program is built at run time"))
        elif "+" in _LIT.sub('""', args):
            out.append((line, "concatenation inside an exec call"))
    for m in _EXEC_VALUE.finditer(text):
        out.append((text.count("\n", 0, m.start()) + 1, f"exec.{m.group(1)} used as a value, not called directly"))
    for m in _EXEC_CMD.finditer(text):
        out.append((text.count("\n", 0, m.start()) + 1, "exec.Cmd is named; nothing may build or hold one by its type"))
    return out

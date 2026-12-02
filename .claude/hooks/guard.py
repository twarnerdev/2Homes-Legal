#!/usr/bin/python3
"""PreToolUse guard for agent sessions in this repo (safety check M8).

2Homes-Legal: GitHub Pages publishes `main` as-is, so any push or merge to main
publishes legal text publicly. Legal text is Troy's to publish.

Called by guard-bash.sh (mode "bash") and guard-files.sh (mode "files") with the
hook's tool-call JSON on stdin. Exit 0 = allow, exit 2 = block (the reason on
stderr is shown to Claude). Any error also blocks: the wrappers turn every
non-zero exit into 2, and main() catches everything.

This is a guard rail, not a sandbox. The real controls are the GitHub ruleset on
main, and Troy being the only person who merges. The aim is to stop the obvious and the accidental.
Written for the macOS system Python (3.9): no match statements, no 3.10+ syntax.
"""
import json
import os
import re
import shlex
import subprocess
import sys

# ---------------------------------------------------------------------------
# Repo-specific configuration (2Homes-Legal)
# ---------------------------------------------------------------------------
# GitHub Pages publishes main directly: any commit that reaches main is public legal text.
REPO = "2Homes-Legal"
PROTECTED_BRANCH = re.compile(r"^(main|master|gh-pages|prod|production|release)([/-].*)?$")
BLOCKED_SUBSTRINGS = [
    ("api.github.com", "direct GitHub API call (repo, Pages and ruleset settings are Troy's)"),
]
BLOCKED_COMMANDS = {
    "printenv": "printing environment variables can expose secrets",
}
# Published pages: shipped iOS builds and the website link to these URLs.
PROTECTED_FILES = {"index.html", "privacy.html", "terms.html", "support.html"}
BLOCK_COMMIT_ON_PROTECTED = True
# Draft markers that must never be published. Checked on every allowed push.
# POSIX ERE for `git grep -E`: macOS git has no \b, so word edges are spelled out.
MARKER_RE = r"\[(NOW|AT RELEASE|CONFIRM)\]|(^|[^A-Za-z0-9_])TODO([^A-Za-z0-9_]|$)|\[Your "
MARKER_PATHS = ["*.html"]
WRITE_PROTECTED = [".claude/", ".github/"]
EXTRA_WRITE_PROTECTED_FILES = ["CNAME", "_config.yml", ".nojekyll"]

# ---------------------------------------------------------------------------
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
WRAPPERS = {"sudo", "command", "exec", "time", "nohup", "nice", "builtin"}
RUNNERS = {"npx", "bunx", "pnpx"}
GH_BLOCKED = {"api", "repo", "secret", "auth", "ruleset", "variable", "workflow", "release", "run", "extension", "alias"}
# .env or .env.<anything> except exactly .env.example
ENV_FILE_RE = re.compile(r"(?<![\w-])\.env(?!\.example(?![\w.*?\[-]))(?![\w-])")
SEPARATORS = {";", "&&", "||", "|", "&", "\n", "(", ")", "|&", ";;"}


class Block(Exception):
    pass


def block(reason):
    raise Block(reason)


def git_out(cwd, *args):
    try:
        r = subprocess.run(["git", "-C", cwd] + list(args), capture_output=True, text=True, timeout=10)
    except Exception:
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def tokenize(cmd):
    lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|()<>\n")
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    try:
        return list(lex)
    except ValueError as e:
        block("could not parse the command (%s); rewrite it without unbalanced quotes" % e)


def split_heredocs(cmd):
    """Return (command_without_bodies, [bodies fed to a shell])."""
    lines = cmd.split("\n")
    out, shell_bodies, i = [], [], 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        m = re.search(r"<<-?\s*(['\"]?)([A-Za-z_][\w]*)\1", line)
        i += 1
        if not m:
            continue
        delim = m.group(2)
        body = []
        while i < len(lines) and lines[i].strip() != delim:
            body.append(lines[i])
            i += 1
        i += 1  # skip the delimiter line
        first = line.strip().split()
        head = os.path.basename(first[0]) if first else ""
        if head in SHELLS or head == "eval":
            shell_bodies.append("\n".join(body))
    return "\n".join(out), shell_bodies


def segments(tokens):
    seg = []
    for t in tokens:
        if t in SEPARATORS:
            if seg:
                yield seg
            seg = []
        else:
            seg.append(t)
    if seg:
        yield seg


def strip_prefix(seg):
    """Drop VAR=value assignments and wrappers like sudo/env/time."""
    i = 0
    while i < len(seg):
        t = seg[i]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
            i += 1
        elif os.path.basename(t) in WRAPPERS:
            i += 1
        elif os.path.basename(t) == "env":
            rest = seg[i + 1:]
            j = 0
            while j < len(rest) and (rest[j].startswith("-") or "=" in rest[j]):
                j += 1
            if j >= len(rest):
                block("bare `env` prints every environment variable, which can expose secrets")
            i += 1 + j
        else:
            break
    return seg[i:]


def check_raw(cmd):
    for needle, why in BLOCKED_SUBSTRINGS:
        if needle in cmd:
            block("`%s` is not allowed here: %s." % (needle, why))
    if ENV_FILE_RE.search(cmd):
        block("commands may not touch .env files (secrets). Only .env.example is allowed.")


def check_push(args, cwd):
    with_value = {"-o", "--push-option", "--receive-pack", "--exec", "--repo"}
    positionals, i = [], 0
    while i < len(args):
        a = args[i]
        if a in with_value:
            i += 2
            continue
        if a.startswith("--"):
            name = a.split("=", 1)[0]
            if name in ("--force", "--force-with-lease", "--force-if-includes", "--mirror",
                        "--delete", "--all", "--prune", "--branches"):
                block("`git push %s` is not allowed (force, delete or mass pushes)." % name)
        elif a.startswith("-") and len(a) > 1:
            if "f" in a[1:] or "d" in a[1:]:
                block("`git push %s` is not allowed (force or delete)." % a)
        else:
            positionals.append(a)
        i += 1
    if len(positionals) < 2:
        block("name the remote and branch explicitly, e.g. `git push origin refs/heads/<branch>:refs/heads/<branch>`; "
              "a bare push can follow an upstream of main.")
    current = git_out(cwd, "rev-parse", "--abbrev-ref", "HEAD") or ""
    for spec in positionals[1:]:
        if spec.startswith("+"):
            block("force refspec `%s` is not allowed." % spec)
        src, _, dst = spec.partition(":")
        if spec.startswith(":"):
            block("deleting a remote branch (`%s`) is not allowed." % spec)
        target = dst if dst else src
        if target == "HEAD":
            target = current
        target = re.sub(r"^refs/heads/", "", target)
        if PROTECTED_BRANCH.match(target):
            block("pushing to `%s` is not allowed: open a pull request; Troy merges." % target)
        if MARKER_RE is not None:
            check_markers(cwd, src or "HEAD")


def check_markers(cwd, ref):
    """Refuse a push while draft markers remain. git grep: 0 = found, 1 = none, else error (block)."""
    try:
        r = subprocess.run(["git", "-C", cwd, "grep", "-nIE", MARKER_RE, ref, "--"] + MARKER_PATHS,
                           capture_output=True, text=True, timeout=20)
    except Exception as e:
        block("could not scan %s for draft markers (%s); failing closed." % (ref, e))
    if r.returncode == 0:
        block("draft markers found in %s; remove them before pushing:\n%s" % (ref, r.stdout[:800]))
    if r.returncode != 1:
        block("could not scan %s for draft markers (%s); failing closed." % (ref, r.stderr.strip()[:300]))


def check_git(seg, cwd):
    args, i = seg[1:], 0
    while i < len(args):
        a = args[i]
        if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace"):
            if a == "-C" and i + 1 < len(args):
                cwd = os.path.join(cwd, os.path.expanduser(args[i + 1]))
            i += 2
        elif a.startswith("-"):
            i += 1
        else:
            break
    if i >= len(args):
        return
    sub, rest = args[i], args[i + 1:]
    if sub == "push":
        check_push(rest, cwd)
    elif sub in ("commit", "merge", "rebase", "cherry-pick", "revert", "am", "reset") and BLOCK_COMMIT_ON_PROTECTED:
        current = git_out(cwd, "rev-parse", "--abbrev-ref", "HEAD") or ""
        if PROTECTED_BRANCH.match(current):
            block("`git %s` on `%s` is not allowed: create a branch first (`git switch -c <branch>`)." % (sub, current))
    elif sub in ("rm", "mv") and PROTECTED_FILES:
        for a in rest:
            if os.path.basename(a) in PROTECTED_FILES:
                block("`git %s %s` is not allowed: shipped app builds link to that page." % (sub, a))
    elif sub == "config" and any(a.startswith("core.hooksPath") for a in rest):
        block("changing core.hooksPath is not allowed.")


def check_segment(seg, cwd, depth):
    seg = strip_prefix(seg)
    if not seg:
        return
    head = os.path.basename(seg[0])
    # Package runners: npx netlify-cli, npm exec netlify, pnpm dlx ...
    if head in RUNNERS or (head in ("npm", "pnpm", "yarn", "bun") and len(seg) > 1 and seg[1] in ("exec", "x", "dlx")):
        rest = seg[1:] if head in RUNNERS else seg[2:]
        pkgs = [t for t in rest if not t.startswith("-")]
        if pkgs:
            name = re.sub(r"(?<=.)@[^/]*$", "", pkgs[0])
            if name in BLOCKED_COMMANDS:
                block("`%s` is not allowed: %s." % (name, BLOCKED_COMMANDS[name]))
        return
    if head in BLOCKED_COMMANDS:
        block("`%s` is not allowed: %s." % (head, BLOCKED_COMMANDS[head]))
    if head in SHELLS or head == "eval":
        inner = None
        if head == "eval":
            inner = " ".join(seg[1:])
        elif "-c" in seg[1:]:
            k = seg.index("-c")
            inner = seg[k + 1] if k + 1 < len(seg) else ""
        if inner is not None:
            check_command(inner, cwd, depth + 1)
        return
    if head == "git":
        check_git(seg, cwd)
    elif head == "gh":
        if len(seg) > 1 and seg[1] in GH_BLOCKED:
            block("`gh %s` is not allowed; use ~/Server/Scripts/github/gh-agent pr ... for pull requests." % seg[1])
        if len(seg) > 2 and seg[1] == "pr" and seg[2] == "merge":
            block("merging is Troy's: `gh pr merge` is not allowed.")
    elif head == "gh-agent":
        if len(seg) > 2 and seg[2] == "merge":
            block("merging is Troy's: `gh-agent pr merge` is not allowed.")
    elif head in ("node", "tsx", "bun", "deno"):
        for a in seg[1:]:
            if os.path.basename(a) == "sync-products.mjs" and "--apply" in seg:
                block("`sync-products.mjs --apply` copies paid files from ../TwoHomes; run it only with Troy.")
    elif head in ("rm", "mv", "unlink") and PROTECTED_FILES:
        for a in seg[1:]:
            if os.path.basename(a) in PROTECTED_FILES:
                block("deleting or renaming `%s` is not allowed: shipped app builds link to it." % a)


def check_command(cmd, cwd, depth=0):
    if depth > 4:
        block("command nests shells too deeply to check.")
    body_free, shell_bodies = split_heredocs(cmd)
    check_raw(body_free)
    for body in shell_bodies:
        check_command(body, cwd, depth + 1)
    for seg in segments(tokenize(body_free)):
        check_segment(seg, cwd, depth)


# ---------------------------------------------------------------------------
def project_root(data):
    return os.path.realpath(os.environ.get("CLAUDE_PROJECT_DIR") or data.get("cwd") or os.getcwd())


def check_files(data):
    tool = data.get("tool_name", "")
    ti = data.get("tool_input") or {}
    cwd = data.get("cwd") or os.getcwd()
    root = project_root(data)
    home = os.path.expanduser("~")
    for key in ("glob", "pattern") if tool in ("Glob", "Grep") else ():
        v = ti.get(key)
        # Any glob or path filter naming .env is refused unless it is exactly .env.example.
        if isinstance(v, str) and ".env" in v and not re.fullmatch(r"[*/.]*\.env\.example", v.strip()):
            block("searching .env files is not allowed (secrets); only .env.example may be opened.")
    paths = [ti.get(k) for k in ("file_path", "notebook_path", "path") if isinstance(ti.get(k), str)]
    writing = tool in ("Edit", "Write", "MultiEdit", "NotebookEdit")
    for p in paths:
        ap = os.path.realpath(os.path.join(cwd, os.path.expanduser(p)))
        for candidate in (p, ap):
            if ENV_FILE_RE.search(candidate):
                block("`%s` is a secrets file; only .env.example may be opened." % p)
        for secret in ("/.netlify/", "/Library/Preferences/netlify", "/.config/netlify", "/.config/stripe"):
            if secret in ap + "/":
                block("`%s` holds deploy or API credentials." % p)
        if writing:
            rel = os.path.relpath(ap, root)
            if not rel.startswith(".."):
                for prefix in WRITE_PROTECTED:
                    if (rel + "/").startswith(prefix):
                        block("`%s` is guard or repo configuration; only Troy changes it (via a reviewed PR)." % rel)
                if rel in EXTRA_WRITE_PROTECTED_FILES:
                    block("`%s` changes how GitHub Pages publishes; only Troy changes it." % rel)
            if ap.startswith(os.path.join(home, ".claude", "settings")):
                block("Claude settings are Troy's to change.")


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        data = json.load(sys.stdin)
        if mode == "bash":
            cmd = (data.get("tool_input") or {}).get("command")
            if not isinstance(cmd, str):
                block("no command found in the tool call.")
            check_command(cmd, data.get("cwd") or os.getcwd())
        elif mode == "files":
            check_files(data)
        else:
            block("guard called with unknown mode %r." % mode)
    except Block as b:
        sys.stderr.write("BLOCKED by %s guard (M8): %s\n" % (REPO, b))
        sys.exit(2)
    except Exception as e:  # fail closed
        sys.stderr.write("BLOCKED by %s guard (M8): guard error (%s: %s); failing closed.\n" % (REPO, type(e).__name__, e))
        sys.exit(2)
    sys.exit(0)


if __name__ == "__main__":
    main()

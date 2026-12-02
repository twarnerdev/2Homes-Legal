#!/usr/bin/python3
"""PreToolUse guard for agent sessions in this repo (safety check M8).

2Homes-Legal: GitHub Pages publishes `main` as-is, so any push or merge to main
publishes legal text publicly. Legal text is Troy's to publish.

Called by guard-bash.sh (mode "bash") and guard-files.sh (mode "files") with the
hook's tool-call JSON on stdin. Exit 0 = allow, exit 2 = block (the reason on
stderr is shown to Claude). Any error also blocks: the wrappers and the settings
hook commands turn every non-zero exit into 2, and main() catches everything.

This is a guard rail, not a sandbox: a script written to a file in one call and
run in another, or deliberately obfuscated commands, can get past it. The real controls are the GitHub
ruleset on main and Troy being the only person who merges.
Written for the macOS system Python (3.9): standard library only, no 3.10+ syntax.
Comparisons are case-insensitive because APFS is (`.Claude/` is `.claude/`).
"""
import fnmatch
import json
import os
import re
import shlex
import subprocess
import sys

# ---------------------------------------------------------------------------
# Repo-specific configuration (2Homes-Legal)
# ---------------------------------------------------------------------------
# GitHub Pages publishes main as-is: any commit that reaches main is public legal text.
REPO = "2Homes-Legal"
PROTECTED_BRANCH = re.compile(r"^(main|master|gh-pages|prod|production|release)([/-].*)?$", re.I)
BLOCKED_SUBSTRINGS = [
    ("api.github.com", "direct GitHub API call (repo, Pages and ruleset settings are Troy's)"),
]
# Paths that may not be touched from the shell at all (reading included: use the Read tool).
PROTECTED_PATHS = [
    (r"(?<![\w-])\.claude(?![\w-])", "guard rules and Claude settings change only through a PR Troy reviews"),
    (r"(?<![\w-])\.github(?![\w-])", "CODEOWNERS and repo config change only through a PR Troy reviews"),
    (r"(?<![\w.-])(cname|_config\.yml|\.nojekyll)(?![\w.-])", "GitHub Pages publishing config is Troy's"),
]
# Names a shell glob must not be able to expand to.
GLOB_CANDIDATES = [".claude", ".github", "cname", "_config.yml", ".nojekyll"]
BLOCKED_COMMANDS = {
    "printenv": "printing environment variables can expose secrets",
}
ENV_GUARD = True
# Published pages: shipped iOS builds and the website link to these URLs (lowercase).
PROTECTED_FILES = {"index.html", "privacy.html", "terms.html", "support.html"}
BLOCK_COMMIT_ON_PROTECTED = True
# Draft markers that must never be published; checked on every allowed push.
# POSIX ERE for `git grep -E`: macOS git has no \b, so word edges are spelled out.
MARKER_RE = r"\[(NOW|AT RELEASE|CONFIRM)\]|(^|[^A-Za-z0-9_])TODO([^A-Za-z0-9_]|$)|\[Your "
MARKER_PATHS = ["*.html"]
WRITE_PROTECTED = [".claude/", ".github/"]
WRITE_PROTECTED_FILES = ["cname", "_config.yml", ".nojekyll"]   # GitHub Pages publishing config

# ---------------------------------------------------------------------------
# Engine (identical in TwoHomesWebsite and 2Homes-Legal; only the block above differs)
# ---------------------------------------------------------------------------
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
INTERPRETERS = {"python", "python3", "node", "perl", "ruby", "osascript", "php"}
# Shell keywords that can precede a command: `{ git push ...; }`, `then`, `do` ...
KEYWORDS = {"{", "}", "!", "then", "do", "else", "elif", "if", "while", "until", "time", "[[", "coproc"}
# Wrappers that run the command after them, with the options that take a value.
WRAPPERS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-U", "-r", "-t"},
    "command": set(), "exec": {"-a"}, "nohup": set(), "builtin": set(), "stdbuf": {"-i", "-o", "-e"},
    "nice": {"-n"}, "caffeinate": {"-t", "-w"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "xargs": {"-n", "-I", "-i", "-L", "-l", "-P", "-d", "-E", "-e", "-s", "-a", "--max-args", "--replace",
              "--delimiter", "--max-procs", "--arg-file", "--max-lines", "--max-chars"},
}
RUNNERS = {"npx", "bunx", "pnpx"}
GH_BLOCKED = {"api", "repo", "secret", "auth", "ruleset", "variable", "workflow", "release", "run", "extension", "alias"}
GREPS = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "ack-grep"}
COMMIT_LIKE = {"commit", "merge", "rebase", "cherry-pick", "revert", "am", "reset"}
# .env or .env.<anything> except exactly .env.example (case-insensitive: APFS is).
ENV_FILE_RE = re.compile(r"(?<![\w-])\.env(?!\.example(?![\w.*?\[-]))(?![\w-])", re.I)
ENV_CANDIDATES = [".env", ".env.local", ".env.production", ".env.development.local"]
# git config keys that can hide commands or change where a push lands.
GIT_RISKY_KEYS = re.compile(r"^(alias\.|core\.hookspath|core\.sshcommand|include\.|includeif\.|remote\.|push\.|branch\.|url\.)", re.I)
# GIT_CONFIG_COUNT/KEY_n/VALUE_n, GIT_CONFIG_PARAMETERS, GIT_CONFIG_GLOBAL/SYSTEM, GIT_CONFIG: config injected via the environment.
GIT_CONFIG_ENV_RE = re.compile(r"(?<![\w])GIT_CONFIG(_[A-Za-z0-9_]*)?=", re.I)
# Git's own config and hooks: never touched from the shell or written with the file tools.
GIT_INTERNAL_RE = re.compile(r"(?<![\w-])\.git/+(config|hooks|info|[^/\s]*[*?\[])", re.I)
GIT_WRITE_PROTECTED = [".git/config", ".git/hooks/", ".git/info/"]
FIND_NAME_OPTS = {"-name", "-iname", "-lname", "-ilname"}
SEPARATORS = {";", "&&", "||", "|", "&", "\n", "(", ")", "|&", ";;", ";&"}
UNRESOLVED = re.compile(r"[$`]")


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
    lex.commenters = ""  # a mid-word `#` must not hide the rest of the line
    try:
        return list(lex)
    except ValueError as e:
        block("could not parse the command (%s); rewrite it without unbalanced quotes" % e)


def split_heredocs(cmd):
    """Return (command without heredoc bodies, bodies to check as commands).

    A body is checked as commands when it is fed to a shell (`bash <<EOF`) or written
    to a script file (`cat > x.sh <<EOF`, or a body starting with #!). Other bodies
    (commit messages, notes) are dropped so their prose is not mistaken for commands."""
    lines = cmd.split("\n")
    out, bodies, i = [], [], 0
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
        i += 1
        words = line.strip().split()
        head = os.path.basename(words[0]).lower() if words else ""
        script_target = re.search(r"(>|\btee\s+(-\S+\s+)*)\s*\S+\.(sh|bash|zsh|command|py|js|mjs)\b", line, re.I)
        if head in SHELLS or head == "eval" or script_target or (body and body[0].startswith("#!")):
            bodies.append("\n".join(body))
    return "\n".join(out), bodies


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


def strip_prefix(seg, seen=None):
    """Drop VAR=value assignments, shell keywords and wrappers (sudo, env, timeout, xargs, ...).
    Assignments are checked by check_token first; `seen` collects the wrapper names dropped."""
    i = 0
    while i < len(seg):
        t = seg[i]
        base = os.path.basename(t).lower()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t) or t in KEYWORDS:
            i += 1
        elif base == "env":
            i += 1
            while i < len(seg) and (seg[i].startswith("-") or "=" in seg[i]):
                if seg[i] in ("-S", "--split-string") or seg[i].startswith("-S"):
                    block("`env -S` is not allowed; run the command directly so it can be checked.")
                i += 2 if seg[i] in ("-u", "--unset", "-C", "--chdir") else 1
            if i >= len(seg):
                block("bare `env` prints every environment variable, which can expose secrets.")
        elif base in WRAPPERS:
            if seen is not None:
                seen.add(base)
            opts = WRAPPERS[base]
            i += 1
            while i < len(seg) and seg[i].startswith("-") and seg[i] != "--":
                i += 2 if seg[i] in opts else 1
            if i < len(seg) and seg[i] == "--":
                i += 1
            if base == "timeout" and i < len(seg):
                i += 1  # the duration
        else:
            break
    return seg[i:]


def message_values(head, seg):
    """Indexes of free-text values (commit messages, PR titles) that are exempt from
    the path and name checks, unless they contain command substitution."""
    keys = set()
    if head == "git" and "commit" in seg or head == "git" and "tag" in seg:
        keys = {"-m", "--message"}
    elif head in ("gh", "gh-agent"):
        keys = {"-t", "--title", "-b", "--body"}
    idx = set()
    for k, t in enumerate(seg[:-1]):
        if t in keys and not re.search(r"\$\(|`|<\(", seg[k + 1]):
            idx.add(k + 1)
    return idx


def glob_hits(token, candidates, cwd=None, root=None, anywhere=False):
    """True if a token containing glob characters could expand to a protected name.

    Dot-names (.claude, .github, .git, .env*) are matched against every path component.
    Other names are checked only where they live: `scripts/x.mjs` in scripts/, a bare name at
    the repo root. So `ls app/*` or `rm -rf .next/*` pass while `scripts/upload*` and a bare `*`
    at the root of 2Homes-Legal (CNAME) do not. anywhere=True (find -name) ignores the location.
    Shell globs only match a leading dot when the pattern starts with one."""
    if not re.search(r"[*?\[]", token):
        return False
    low = token.lower()
    parts = low.split("/")
    last = parts[-1]
    for cand in candidates:
        c = cand.lower()
        if c.startswith("."):
            for part in parts:  # every path component: `.cl*/settings.json`
                if re.search(r"[*?\[]", part) and part.startswith(".") and fnmatch.fnmatchcase(c, part):
                    return True
            continue
        cdir, _, cbase = c.rpartition("/")
        if last.startswith(".") or not fnmatch.fnmatchcase(cbase, last):
            continue
        if anywhere or cwd is None or root is None:
            return True
        pdir = "/".join(token.split("/")[:-1]) if "/" in token else ""
        if token.startswith("/") and not pdir:
            pdir = "/"
        base_dir = os.path.realpath(cwd)
        absdir = os.path.normpath(os.path.join(base_dir, os.path.expanduser(pdir))).lower() if pdir else base_dir.lower()
        target = os.path.join(os.path.realpath(root), cdir).lower().rstrip("/") if cdir else os.path.realpath(root).lower()
        if absdir == target or fnmatch.fnmatchcase(target, absdir):
            return True
    return False


def check_token(t, exclusion=False, cwd=None, root=None, anywhere=False):
    """exclusion: the token is an exclude filter (`--exclude=.env*`, `-g '!.env*'`), so naming .env is fine.
    anywhere: the token is a find -name pattern, which matches in every folder."""
    low = t.lower()
    if GIT_CONFIG_ENV_RE.search(t):
        block("setting GIT_CONFIG_* variables is not allowed (they inject git config such as aliases or push mappings).")
    if GIT_INTERNAL_RE.search(t):
        block("`%s`: git's own config, hooks and info files may not be touched from the shell." % t[:80])
    for needle, why in BLOCKED_SUBSTRINGS:
        if needle in low:
            block("`%s` is not allowed here: %s." % (needle, why))
    if ENV_GUARD and not exclusion and ENV_FILE_RE.search(t):
        block("commands may not touch .env files (secrets). Only .env.example is allowed.")
    for rx, why in PROTECTED_PATHS:
        if re.search(rx, t, re.I):
            block("`%s` may not be touched from the shell: %s." % (t[:80], why))
    if glob_hits(t, [".git"] + GLOB_CANDIDATES + ([] if exclusion or not ENV_GUARD else ENV_CANDIDATES),
                 cwd, root, anywhere):
        block("the pattern `%s` could match a protected or secret file; name files explicitly." % t)


def is_root_or_above(path, cwd, root):
    p = os.path.realpath(os.path.join(cwd, os.path.expanduser(path)))
    return p == root or root.startswith(p.rstrip("/") + "/")


def check_recursive_grep(head, seg, cwd, root, fed=False):
    """fed: the file list comes from elsewhere (xargs, find -exec), which can include .env files."""
    args = seg[1:]
    low = [a.lower() for a in args]
    excludes_env = any((a.startswith("--exclude") or a.startswith("--glob") or a.startswith("-g") or
                        (k > 0 and low[k - 1] in ("-g", "--glob", "--exclude")))
                       and ".env" in a for k, a in enumerate(low))
    if excludes_env:
        return
    if fed:
        block("`%s` run by xargs or find -exec can read .env files from the file list; add "
              "--exclude='.env*' (grep) / -g '!.env*' (rg), or list files explicitly." % head)
    if head in ("grep", "egrep", "fgrep"):
        recursive = any(a in ("--recursive", "--dereference-recursive", "-d=recurse") or
                        (a.startswith("-") and not a.startswith("--") and ("r" in a or "R" in a))
                        for a in args)
        if not recursive:
            return
    elif head == "rg":
        if not any(a in ("--hidden", "--no-ignore", "-.") or a.startswith("--no-ignore") or
                   re.match(r"^-u+$", a) for a in args):
            return  # rg skips hidden and gitignored files (.env*) by default
    # paths: non-option arguments after the pattern
    pos, k, have_pattern = [], 0, any(a in ("-e", "-f", "--regexp", "--file") for a in args)
    while k < len(args):
        a = args[k]
        if a.startswith("-"):
            k += 2 if a in ("-e", "-f", "--regexp", "--file", "-g", "--glob", "-m", "-A", "-B", "-C", "-t", "--type") else 1
            continue
        pos.append(a)
        k += 1
    paths = pos if have_pattern else pos[1:]
    if not paths:
        paths = ["."]
    for p in paths:
        if is_root_or_above(p, cwd, root) or re.search(r"[*?\[]", p):
            block("recursive `%s` over the project root can read .env files; search a subfolder or add "
                  "--exclude='.env*' (grep) / -g '!.env*' (rg)." % head)


def check_push(args, cwd):
    with_value = {"-o", "--push-option", "--receive-pack", "--exec", "--repo"}
    positionals, i = [], 0
    while i < len(args):
        a = args[i]
        if a in with_value:
            i += 2
            continue
        if a.startswith("--"):
            name = a.split("=", 1)[0].lower()
            if name in ("--force", "--force-with-lease", "--force-if-includes", "--mirror",
                        "--delete", "--all", "--prune", "--branches", "--tags"):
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
    for spec in positionals:
        if UNRESOLVED.search(spec):
            block("`%s` uses a variable or substitution; write the branch name literally." % spec)
    current = git_out(cwd, "rev-parse", "--abbrev-ref", "HEAD") or ""
    for spec in positionals[1:]:
        if spec.startswith("+"):
            block("force refspec `%s` is not allowed." % spec)
        if spec.startswith(":"):
            block("deleting a remote branch (`%s`) is not allowed." % spec)
        src, _, dst = spec.partition(":")
        if not dst:
            check_implicit_push_target(cwd, positionals[0], src)
        target = dst if dst else src
        if target in ("HEAD", "@"):
            target = current
        if target.startswith("refs/heads/"):
            target = target[len("refs/heads/"):]
        elif target.startswith("heads/"):
            target = target[len("heads/"):]
        elif target.startswith("refs/") or target.startswith("tags/"):
            block("only branch pushes are allowed (`%s`)." % spec)
        if PROTECTED_BRANCH.match(target):
            block("pushing to `%s` is not allowed: open a pull request; Troy merges." % target)
        if MARKER_RE is not None:
            check_markers(cwd, src or "HEAD")


def check_implicit_push_target(cwd, remote, src):
    """A push without `:dst` can be redirected by remote.<name>.push or by the branch's upstream
    (branch.<src>.merge with push.default=upstream). Refuse unless neither is configured to a
    protected branch; git_out returns None both for "not set" and for errors, so errors on the
    remote.*.push lookup are treated as "set"."""
    try:
        r = subprocess.run(["git", "-C", cwd, "config", "--get-regexp", r"^remote\..*\.push$"],
                           capture_output=True, text=True, timeout=10)
    except Exception as e:
        block("could not read the push configuration (%s); write the push as src:dst." % e)
    if r.returncode not in (0, 1) or r.stdout.strip():
        block("a remote.*.push mapping is configured (or could not be read); write the push as "
              "`refs/heads/<branch>:refs/heads/<branch>` so its target can be checked.")
    name = src[len("refs/heads/"):] if src.startswith("refs/heads/") else src
    if name in ("HEAD", "@"):
        name = git_out(cwd, "rev-parse", "--abbrev-ref", "HEAD") or ""
    merge = git_out(cwd, "config", "--get", "branch.%s.merge" % name) or ""
    up = merge[len("refs/heads/"):] if merge.startswith("refs/heads/") else merge
    if up and PROTECTED_BRANCH.match(up):
        block("`%s` tracks `%s`, so a push without `:dst` can land there; write the push as "
              "`refs/heads/%s:refs/heads/%s`." % (name, up, name, name))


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
        if a.lower().startswith("--config-env"):
            block("`git --config-env` is not allowed (in any form).")
        if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace"):
            val = args[i + 1] if i + 1 < len(args) else ""
            if a == "-c" and GIT_RISKY_KEYS.match(val):
                block("`git -c %s` is not allowed (it can hide git commands or change where a push lands)." % val)
            if a == "-C":
                cwd = os.path.join(cwd, os.path.expanduser(val))
            i += 2
        elif a.startswith("--git-dir=") or a.startswith("--work-tree="):
            i += 1
        elif a.startswith("-"):
            i += 1
        else:
            break
    if i >= len(args):
        return
    sub, rest = args[i], args[i + 1:]
    if git_out(cwd, "config", "--get", "alias." + sub):
        block("`git %s` is a git alias; run the full git command so it can be checked." % sub)
    if sub == "push":
        check_push(rest, cwd)
    elif sub in COMMIT_LIKE and BLOCK_COMMIT_ON_PROTECTED:
        current = git_out(cwd, "rev-parse", "--abbrev-ref", "HEAD") or ""
        if PROTECTED_BRANCH.match(current):
            block("`git %s` on `%s` is not allowed: create a branch first (`git switch -c <branch>`)." % (sub, current))
    elif sub in ("rm", "mv") and PROTECTED_FILES:
        for a in rest:
            if os.path.basename(a).lower() in PROTECTED_FILES:
                block("`git %s %s` is not allowed: shipped app builds link to that page." % (sub, a))
    elif sub == "config" and any(GIT_RISKY_KEYS.match(a) for a in rest):
        block("changing git aliases, includes, hooks, remotes, push or branch settings is not allowed.")


def check_segment(seg, cwd, root, depth):
    for t in seg:  # assignments before the command are dropped by strip_prefix, so check them here
        if GIT_CONFIG_ENV_RE.search(t):
            block("setting GIT_CONFIG_* variables is not allowed (they inject git config such as aliases or push mappings).")
    seen = set()
    seg = strip_prefix(seg, seen)
    if not seg:
        return
    head = os.path.basename(seg[0]).lower()  # APFS is case-insensitive: NETLIFY runs netlify
    exempt = message_values(head, seg)
    for k, t in enumerate(seg):
        if k not in exempt:
            low = t.lower()
            exclusion = (low.startswith("--exclude") or low.startswith("--glob=!") or
                         (k > 0 and seg[k - 1] in ("-g", "--glob", "--iglob") and low.startswith("!")))
            anywhere = k > 0 and seg[k - 1].lower() in FIND_NAME_OPTS
            check_token(t, exclusion, cwd, root, anywhere)
    if head == "find" and ENV_GUARD:
        for k, t in enumerate(seg):
            if t in ("-exec", "-execdir", "-ok", "-okdir") and k + 1 < len(seg):
                inner = os.path.basename(seg[k + 1]).lower()
                if inner in GREPS:
                    end = next((j for j in range(k + 1, len(seg)) if seg[j] in (";", "+", "\\;")), len(seg))
                    check_recursive_grep(inner, seg[k + 1:end], cwd, root, fed=True)
    # yarn/pnpm/bun run a package's bin by name (`yarn netlify`), like npx.
    pm_bin = head in ("yarn", "pnpm", "bun") and len(seg) > 1 and not seg[1].startswith("-")
    if head in RUNNERS or pm_bin or (head == "npm" and len(seg) > 1 and seg[1] in ("exec", "x")):
        rest = seg[1:] if head in RUNNERS else seg[2:] if seg[1] in ("exec", "x", "dlx", "run") else seg[1:]
        pkgs = [t for t in rest if not t.startswith("-")]
        if pkgs:
            name = re.sub(r"(?<=.)@[^/]*$", "", pkgs[0]).lower()
            if name in BLOCKED_COMMANDS:
                block("`%s` is not allowed: %s." % (name, BLOCKED_COMMANDS[name]))
        return
    if head in BLOCKED_COMMANDS:
        block("`%s` is not allowed: %s." % (head, BLOCKED_COMMANDS[head]))
    if head in SHELLS or head == "eval":
        inner = None
        if head == "eval":
            inner = " ".join(seg[1:])
        else:
            for k, a in enumerate(seg[1:], 1):
                if a.startswith("-") and not a.startswith("--") and "c" in a:
                    inner = seg[k + 1] if k + 1 < len(seg) else ""
                    break
        if inner is not None:
            check_command(inner, cwd, depth + 1)
        return
    if head in INTERPRETERS:
        for k, a in enumerate(seg[1:], 1):
            if a in ("-c", "-e", "-p", "--eval", "--print", "-E") and k + 1 < len(seg):
                code = seg[k + 1]
                if re.search(r"\bgit\b", code) and re.search(r"\b(push|merge|commit|reset|config)\b", code):
                    block("git commands inside `%s` code are not allowed; run git directly so it can be checked." % head)
                for word in BLOCKED_COMMANDS:
                    if re.search(r"['\"\s]%s['\"\s]" % re.escape(word), " " + code.lower() + " "):
                        block("`%s` inside `%s` code is not allowed: %s." % (word, head, BLOCKED_COMMANDS[word]))
    if head == "git":
        check_git(seg, cwd)
    elif head == "gh":
        if len(seg) > 1 and seg[1].lower() in GH_BLOCKED:
            block("`gh %s` is not allowed; use ~/Server/Scripts/github/gh-agent pr ... for pull requests." % seg[1])
        if len(seg) > 2 and seg[1] == "pr" and seg[2].lower() == "merge":
            block("merging is Troy's: `gh pr merge` is not allowed.")
    elif head == "gh-agent":
        if len(seg) > 2 and seg[2].lower() == "merge":
            block("merging is Troy's: `gh-agent pr merge` is not allowed.")
    elif head in ("node", "tsx", "bun", "deno"):
        if any(os.path.basename(a).lower() == "sync-products.mjs" for a in seg[1:]) and "--apply" in seg:
            block("`sync-products.mjs --apply` copies paid files from ../TwoHomes; run it only with Troy.")
    elif head in ("rm", "mv", "unlink", "srm", "trash") and PROTECTED_FILES:
        for a in seg[1:]:
            if os.path.basename(a).lower() in PROTECTED_FILES or glob_hits(a, sorted(PROTECTED_FILES), cwd, root):
                block("deleting or renaming `%s` is not allowed: shipped app builds link to it." % a)
    elif head in GREPS and ENV_GUARD:
        check_recursive_grep(head, seg, cwd, root, fed="xargs" in seen)


def check_command(cmd, cwd, depth=0):
    if depth > 4:
        block("command nests shells too deeply to check.")
    root = project_root({"cwd": cwd})
    body_free, bodies = split_heredocs(cmd)
    for body in bodies:
        check_command(body, cwd, depth + 1)
    for seg in segments(tokenize(body_free)):
        check_segment(seg, cwd, root, depth)
        # follow a literal `cd <dir>` so later globs are judged from the right folder
        if len(seg) == 2 and seg[0] == "cd" and not UNRESOLVED.search(seg[1]) and not re.search(r"[*?\[]", seg[1]):
            cwd = os.path.join(cwd, os.path.expanduser(seg[1]))


# ---------------------------------------------------------------------------
def project_root(data):
    return os.path.realpath(os.environ.get("CLAUDE_PROJECT_DIR") or data.get("cwd") or os.getcwd())


def expand_braces(g):
    m = re.search(r"\{([^{}]*)\}", g)
    if not m:
        return [g]
    out = []
    for alt in m.group(1).split(","):
        out.extend(expand_braces(g[:m.start()] + alt + g[m.end():]))
    return out


def glob_could_match_env(g):
    for pat in expand_braces(g.lower().lstrip("!")):
        for cand in ENV_CANDIDATES + ["sub/" + c for c in ENV_CANDIDATES]:
            if fnmatch.fnmatchcase(cand, pat) or fnmatch.fnmatchcase(os.path.basename(cand), pat.split("/")[-1]):
                return True
    return False


def check_files(data):
    tool = data.get("tool_name", "")
    ti = data.get("tool_input") or {}
    cwd = data.get("cwd") or os.getcwd()
    root = project_root(data)
    home = os.path.expanduser("~")
    if ENV_GUARD and tool == "Glob":
        v = ti.get("pattern")
        if isinstance(v, str) and ".env" in v.lower() and not re.fullmatch(r"[*/.]*\.env\.example", v.strip(), re.I):
            block("listing .env files is not allowed (secrets); only .env.example may be opened.")
    if ENV_GUARD and tool == "Grep":
        g = ti.get("glob") if isinstance(ti.get("glob"), str) else ""
        typ = ti.get("type") if isinstance(ti.get("type"), str) else ""
        path = ti.get("path") if isinstance(ti.get("path"), str) else ""
        if g and glob_could_match_env(g):
            block("the Grep glob `%s` could match .env files (secrets); use a narrower glob such as `*.ts`." % g)
        if not g and not typ and is_root_or_above(path or ".", cwd, root):
            block("Grep over the project root without a glob or type can read .env files; add a glob "
                  "(e.g. `*.{ts,tsx}`), a type, or a subfolder path.")
    paths = [ti.get(k) for k in ("file_path", "notebook_path", "path") if isinstance(ti.get(k), str)]
    writing = tool in ("Edit", "Write", "MultiEdit", "NotebookEdit")
    for p in paths:
        ap = os.path.realpath(os.path.join(cwd, os.path.expanduser(p)))
        if ENV_GUARD:
            for candidate in (p, ap):
                if ENV_FILE_RE.search(candidate):
                    block("`%s` is a secrets file; only .env.example may be opened." % p)
        lap = ap.lower() + "/"
        for secret in ("/.netlify/", "/library/preferences/netlify", "/.config/netlify", "/.config/stripe"):
            if secret in lap:
                block("`%s` holds deploy or API credentials." % p)
        if writing:
            rel = os.path.relpath(ap, root).lower()
            if not rel.startswith(".."):
                for prefix in WRITE_PROTECTED + GIT_WRITE_PROTECTED:
                    if (rel + "/").startswith(prefix):
                        block("`%s` is guard or repo configuration; only Troy changes it (via a reviewed PR)." % rel)
                if rel in WRITE_PROTECTED_FILES:
                    block("`%s` changes how GitHub Pages publishes; only Troy changes it." % rel)
            if lap.startswith(os.path.join(home, ".claude").lower() + "/settings"):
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

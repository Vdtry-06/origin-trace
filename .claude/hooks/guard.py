#!/usr/bin/env python3
"""PreToolUse guard for autopilot runs.

Reads the tool call as JSON on stdin. Exits 2 (block, reason on stderr) for actions that docs/autopilot.md
forbids; exits 0 otherwise. Patterns are deliberately broad: a false block stops the run, which is safe.
"""
import json
import re
import sys

OWN_REPOS = ("vdtry-06/origin-trace", "vdtry-06/origin-trace-thesis")

BASH_BLOCKS = [
    (r"\bgit\s+push\b[^\n]*(\s--force\b|\s--force-with-lease\b|\s-f\b|\s\+\S)", "force push"),
    (r"\bgit\s+push\b[^\n]*(\s--delete\b|\s-d\b|\s:\S)", "deleting a remote branch or tag"),
    (r"\bgit\s+tag\s+(-d|--delete)\b", "deleting a tag"),
    (r"\bgit\s+(rebase|filter-branch|filter-repo)\b", "rewriting history"),
    (r"\bgit\s+reflog\s+expire\b", "rewriting history"),
    (r"--no-verify\b", "skipping hooks"),
    (r"\bgit\s+config\b[^\n]*\buser\.(name|email|signingkey)\b", "changing the git identity"),
    (r"\bgh\s+(repo|release)\s+delete\b", "deleting a repository or release"),
    (r"(?i)co-authored-by|generated with claude|🤖", "AI attribution in a commit or PR"),
    (r"\.(pem|key)\b[^\n]*(cat|type|less|more|head|tail)\b|\b(cat|type|less|more|head|tail)\b[^\n]*\.(pem|key)\b",
     "reading a key file"),
]

# The user's own Claude folder (settings, sessions, saved tool outputs), in any spelling: ~, $HOME, $env:USERPROFILE,
# %USERPROFILE%, or an absolute path under a home directory, any case. The repository's own .claude/ is not it.
HOME_CLAUDE = re.compile(
    r"(?i)(~|\$home|\$env:(userprofile|home)|%userprofile%|%home%|[a-z]:[/\\]users[/\\][^/\\\s\"']+|/(home|users)/[^/\\\s\"']+|/root)"
    r"[/\\]\.claude\b")

# gh options that make gh read a local file and send it to GitHub.
GH_FILE_ARG = re.compile(r"(?:--body-file|--input|-F|--field|-f)[\s=]+[\"']?@?([^\s\"']+)")

PROTECTED_PATHS = [r"(^|[/\\])\.claude([/\\]|$)", r"(^|[/\\])docs[/\\]autopilot\.md$"]


def block(reason: str) -> None:
    print(f"autopilot guard: blocked ({reason}). See docs/autopilot.md section 6.", file=sys.stderr)
    sys.exit(2)


def check_gh_repo(cmd: str) -> None:
    # gh commands that write to GitHub must target the owner's repositories.
    if not re.search(r"\bgh\s+(issue|pr)\s+(create|comment|edit|close|reopen|merge|review)\b|\bgh\s+api\b[^\n]*-X\s*(POST|PATCH|PUT|DELETE)", cmd):
        return
    targets = re.findall(r"(?:-R|--repo)[\s=]+([\w.-]+/[\w.-]+)", cmd)
    targets += re.findall(r"\brepos/([\w.-]+/[\w.-]+)", cmd)
    targets += re.findall(r"github\.com/([\w.-]+/[\w.-]+)", cmd)
    for t in targets:
        if t.lower().removesuffix(".git") not in OWN_REPOS:
            block(f"writing to another repository ({t})")


def check_home_claude_bash(cmd: str) -> None:
    # A gh command only sends text, so the folder's name inside a comment or PR body is harmless; block gh only
    # when it is told to read a file from that folder. Every other command is blocked if it names the folder.
    if re.match(r"\s*gh\s", cmd):
        for arg in GH_FILE_ARG.findall(cmd):
            if HOME_CLAUDE.search(arg):
                block("sending a file from ~/.claude")
        return
    if HOME_CLAUDE.search(cmd):
        block("reading or changing ~/.claude")


def main() -> None:
    try:
        call = json.load(sys.stdin)
    except Exception:
        block("unreadable tool call")
    tool = call.get("tool_name", "")
    inp = call.get("tool_input", {}) or {}

    if tool == "Bash":
        cmd = inp.get("command", "")
        for pattern, reason in BASH_BLOCKS:
            if re.search(pattern, cmd):
                block(reason)
        check_gh_repo(cmd)
        check_home_claude_bash(cmd)
    elif tool in ("Edit", "Write", "MultiEdit", "NotebookEdit"):
        path = inp.get("file_path", "") or inp.get("notebook_path", "")
        for pattern in PROTECTED_PATHS:
            if re.search(pattern, path):
                block(f"editing {path}")
        text = json.dumps(inp)
        if re.search(r"(?i)co-authored-by:|generated with claude", text):
            block("AI attribution in a file")
    elif tool in ("Read", "Grep", "Glob"):
        paths = [inp.get("file_path", ""), inp.get("path", ""), inp.get("pattern", "") if tool == "Glob" else ""]
        for path in paths:
            if path and HOME_CLAUDE.search(path):
                block(f"reading ~/.claude ({tool})")
            if path and re.search(r"(?i)\.(pem|key)$", path):
                block("reading a key file")
    sys.exit(0)


if __name__ == "__main__":
    main()

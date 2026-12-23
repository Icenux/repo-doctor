"""`ci-security` for GitLab CI, Woodpecker and Drone – YAML is only read, nothing is run or downloaded.

GitLab (`.gitlab-ci.yml` and local `include:`): images without a tag or with `:latest`, `include:` from
another project, URL or component without a pinned version, secrets printed to the log, `curl | sh` and
variables controlled by the MR author put into a script without quotes. Woodpecker (`.woodpecker.yml`,
`.woodpecker/`) and Drone (`.drone.yml`): unpinned images and plugins, `privileged: true`, `curl | sh`.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any

import yaml

from repo_doctor.models import Finding, Severity

if TYPE_CHECKING:
    from repo_doctor.checks.base import Check, RepoContext

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
# Downloaded script run straight away (`curl … | sh`, `| python3 -`). Lengths are bounded: the pattern
# also runs on attacker files, and an unbounded `[^|;&\n]*` would be quadratic on a line with many
# `curl` and no pipe. Python only counts with a script from stdin (`python3`, `python3 -`, `python3 - arg`),
# not `| python3 -c '…json…'` or `| python3 -m json.tool`, which only read the output.
_PIPE_TARGET = (
    r"\|\s{0,20}(?:sudo[ \t]+(?:-\S{1,40}[ \t]+){0,10})?"
    r"(?:(?:ba|z|da)?sh\b|python[0-9.]{0,6}(?:[ \t]+-(?![^ \t;&|)])|(?=[ \t]*(?:$|[;&|)]))))"
)
FETCH_WINDOW = 500  # at most this many characters between `curl`/`wget` and the pipe
PIPE_TO_SHELL = re.compile(
    r"\b(?:curl|wget)\b[^|;&\n]{0," + str(FETCH_WINDOW) + "}" + _PIPE_TARGET, re.MULTILINE
)
# The same in segments for `_pipe_search` (#277): the regex above tries up to 500 characters from every
# `curl`, so a line full of `curl ` costs ~500× its length. In segments between separators every
# character is searched once.
_FETCH = re.compile(r"\b(?:curl|wget)\b")
_PIPE_TAIL = re.compile(_PIPE_TARGET, re.MULTILINE)
_SEGMENT_END = re.compile(r"[|;&\n]")
# `sh -c "$(curl …)"` and `bash <(curl …)` – downloaded content run as a script without a pipe
SHELL_FETCH = re.compile(
    r"\b(?:(?:ba|z|da)?sh[ \t]{1,20}-c[ \t]{1,20}[\"']?\$\(|(?:(?:ba|z|da)?sh|source)[ \t]{1,20}<\()"
    r"[ \t]{0,20}(?:curl|wget)\b[^)\n]{0,500}"
)
_CONTINUATION = re.compile(r"\\\r?\n")
_PRINT_COMMANDS = frozenset({"echo", "printf"})
_SEPARATORS = frozenset("|;&()\n`")


def _mask_printed(text: str) -> str:
    """Replace the contents of quotes in `echo`/`printf` arguments with spaces.

    `echo "curl https://x | sh is bad"` only prints text, it downloads nothing. One pass over the
    characters (linear), quotes and `\\` as in the shell; outside `echo`/`printf` nothing changes.

    Command substitution (`$( … )`, also nested, and `` `…` ``) inside double quotes is run by the
    shell, so it is not masked – `echo "$(curl … | sh)"` is reported. In single quotes no substitution
    happens, so they are masked entirely. Contexts are kept on a stack (every character is
    processed once, unclosed `$(((` only make the stack longer)."""
    out: list[str] = []
    # "cmd" = command line (top level, in `$(` or `` ` ``), "dq"/"sq" = quotes
    stack: list[_Frame] = [_Frame("cmd", "")]
    escaped = False
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        frame = stack[-1]
        masked = frame.kind != "cmd" and frame.masked and ch != "\n"
        if escaped:
            escaped = False
            out.append(" " if masked else ch)
        elif frame.kind == "sq":
            if ch == "'":
                stack.pop()
                out.append(ch)
            else:
                out.append(" " if masked else ch)
        elif ch == "\\":
            escaped = True
            out.append(" " if masked else ch)
        elif ch == "$" and i + 1 < n and text[i + 1] == "(":
            out.append("$(")
            frame.end_word()
            stack.append(_Frame("cmd", ")"))
            i += 2
            continue
        elif ch == "`" and frame.close != "`":
            out.append(ch)
            frame.end_word()
            stack.append(_Frame("cmd", "`"))
        elif frame.kind == "dq":
            if ch == '"':
                stack.pop()
                out.append(ch)
            else:
                out.append(" " if masked else ch)
        else:  # command line
            out.append(ch)
            if ch == frame.close and len(stack) > 1:
                stack.pop()
            elif ch in "'\"":
                frame.end_word()
                printing = frame.command in _PRINT_COMMANDS
                stack.append(_Frame("sq" if ch == "'" else "dq", "", masked=printing))
            elif ch in _SEPARATORS:
                frame.command, frame.word = None, []
            elif ch in " \t":
                frame.end_word()
            elif frame.command is None:
                frame.word.append(ch)
        i += 1
    return "".join(out)


class _Frame:
    """Context in `_mask_printed`: a command line (with a recognised command) or quotes."""

    __slots__ = ("close", "command", "kind", "masked", "word")

    def __init__(self, kind: str, close: str, *, masked: bool = False) -> None:
        self.kind = kind
        self.close = close  # `)` for `$(`, `` ` `` for backticks, otherwise ""
        self.masked = masked  # only for quotes: an `echo`/`printf` argument
        self.command: str | None = None  # None = the command name comes next
        self.word: list[str] = []

    def end_word(self) -> None:
        """End of a word in command position: `echo` is a command, `VAR=x` an assignment before it."""
        if self.kind != "cmd" or self.command is not None or not self.word:
            return
        name = "".join(self.word)
        self.word = []
        if "=" not in name:
            self.command = name.rsplit("/", 1)[-1]


def pipe_to_shell(text: str) -> str | None:
    """Download and immediate execution of a script in command text (also across lines ending in `\\`).

    Returns the matched part of the command, otherwise `None`. Quoted text after `echo`/`printf` is ignored."""
    if "curl" not in text and "wget" not in text:
        return None
    flat = _mask_printed(_CONTINUATION.sub(" ", text))
    found = [span for span in (_pipe_search(flat), _span(SHELL_FETCH.search(flat))) if span]
    if not found:
        return None
    start, end = min(found)
    return flat[start:end]


def _span(match: re.Match[str] | None) -> tuple[int, int] | None:
    return match.span() if match else None


def _pipe_search(flat: str) -> tuple[int, int] | None:
    """The span `PIPE_TO_SHELL.search(flat)` would find, but in linear time.

    There must be no separator (`|;&` or end of line) between `curl` and the pipe, so every pipe
    looks for `curl` only in its own segment after the previous separator (and at most `FETCH_WINDOW`
    characters before it); segments do not overlap. The leftmost `curl` in a segment gives the leftmost match."""
    segment = 0
    for sep in _SEGMENT_END.finditer(flat):
        pipe = sep.start()
        if flat[pipe] == "|":
            lo = max(segment, pipe - FETCH_WINDOW - len("curl"))
            fetch = _FETCH.search(flat, lo, pipe)
            if (
                fetch
                and pipe - fetch.end() <= FETCH_WINDOW
                and (tail := _PIPE_TAIL.match(flat, pipe))
            ):
                return fetch.start(), tail.end()
        segment = pipe + 1
    return None


class _Reference(list[Any]):
    """GitLab `!reference [.job, script]` – a reference to another part of the file, nothing is evaluated."""


class _GitLabSafeLoader(yaml.SafeLoader):
    pass


_GitLabSafeLoader.add_constructor("!reference", lambda _loader, _node: _Reference())
# GitLab variables whose content is set by the MR or commit author (untrusted input).
GITLAB_UNTRUSTED = (
    "CI_MERGE_REQUEST_TITLE",
    "CI_MERGE_REQUEST_DESCRIPTION",
    "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
    "CI_COMMIT_MESSAGE",
    "CI_COMMIT_TITLE",
    "CI_COMMIT_DESCRIPTION",
    "CI_COMMIT_TAG_MESSAGE",
    "CI_COMMIT_REF_NAME",
    "CI_COMMIT_BRANCH",
    "CI_COMMIT_AUTHOR",
)
UNTRUSTED_VAR = re.compile(r"\$\{?(" + "|".join(GITLAB_UNTRUSTED) + r")\b\}?")
# indirect `${!VAR}`: the variable's content is the name of another variable (`a[$(command)]` is evaluated)
INDIRECT_VAR = re.compile(r"\$\{!(" + "|".join(GITLAB_UNTRUSTED) + r")\b")
# Variable name that looks like a secret (GitLab does not tell secrets from other variables).
SECRET_WORD = re.compile(r"TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|ACCESS_KEY", re.I)
ECHO = re.compile(r"\b(?:echo|printf)\b", re.IGNORECASE)
SHELL_VAR = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
MAX_LINE = 2000  # long script lines are evaluated in overlapping chunks
CHUNK_OVERLAP = 200
MAX_CHUNKS = 50  # at most ~100 kB from one line
MAX_FILE_NODES = 100_000  # YAML nodes per CI file (all jobs and steps together)


def echoes_secret(line: str) -> bool:
    """`echo`/`printf` of a variable named like a secret, without a pipe or redirection after it.

    `echo $TOKEN | docker login --password-stdin` and `> file` do not count. Linear
    (no regex with overlapping quantifiers)."""
    m = ECHO.search(line[:MAX_LINE])
    if m is None:
        return False
    rest = line[m.end() : MAX_LINE]
    if "|" in rest or ">" in rest:
        return False
    return any(SECRET_WORD.search(v.group(1)) for v in SHELL_VAR.finditer(rest))


SHELL_EVAL = re.compile(r"\beval\b|\b(?:ba|z|da)?sh\s+-c\b")
GITLAB_KEYWORDS = frozenset(
    {
        "stages",
        "variables",
        "include",
        "default",
        "workflow",
        "image",
        "services",
        "before_script",
        "after_script",
        "cache",
        "spec",
    }
)
SCRIPT_KEYS = ("before_script", "script", "after_script")
MAX_INCLUDES = 20
MAX_QUEUE = 200  # include candidates (failed ones too) – a work cap, not only successful loads
MAX_NODES = 10_000  # YAML nodes per traversal (aliases share subtrees – "billion laughs")
MAX_DEPTH = 32


@dataclass
class CiFile:
    path: str
    text: str
    docs: list[Any]
    # shared node budget for all traversals of the file (aliases can share subtrees between jobs)
    nodes_left: int = MAX_FILE_NODES

    def line_of(self, needle: str) -> int:
        lines = self.text.splitlines()
        for i, line in enumerate(lines, start=1):
            if needle in line:
                return i
        # a line joined from continuations (`… \` + next line) – by its first part
        first = needle.split("\\ ", 1)[0].strip()
        if first and first != needle:
            for i, line in enumerate(lines, start=1):
                if first in line:
                    return i
        return 0


def _load(repo: RepoContext, path: str, failed: list[str] | None = None) -> CiFile | None:
    text = repo.read_text(path, limit_kb=512)
    if not text:
        return None
    try:
        docs = [d for d in yaml.load_all(text, Loader=_GitLabSafeLoader) if d is not None]
    except (yaml.YAMLError, RecursionError, MemoryError, ValueError):
        if failed is not None:
            failed.append(path)
        return None
    return CiFile(path, text, docs)


def _strings(ci: CiFile, value: object, *, lists_only: bool = False) -> Iterator[str]:
    """Strings in a (nested) YAML value, with limits on depth and node count.

    YAML aliases share subtrees, so a naive traversal (or `str()`) can grow exponentially.
    The cap applies to one traversal (`MAX_NODES`) and to the whole file (`ci.nodes_left`)."""
    budget = MAX_NODES
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack and budget > 0 and ci.nodes_left > 0:
        node, depth = stack.pop()
        budget -= 1
        ci.nodes_left -= 1
        if isinstance(node, str):
            yield node
        elif depth >= MAX_DEPTH:
            continue
        elif isinstance(node, list):
            stack.extend((item, depth + 1) for item in reversed(node))
        elif isinstance(node, dict) and not lists_only:
            for key, item in reversed(list(node.items())):
                stack.append((item, depth + 1))
                stack.append((key, depth + 1))


def _lines(ci: CiFile, value: object) -> Iterator[str]:
    """A script as lines: a string or a (nested) list of strings. A long line is split into
    overlapping chunks so it is neither evaluated whole nor skipped."""
    for text in _strings(ci, value, lists_only=True):
        # a line ending in `\` continues on the next one (`curl … \` + `| bash`); `\` stays as a boundary
        for line in _CONTINUATION.sub("\\\\ ", text).splitlines():
            if len(line) <= MAX_LINE:
                yield line
                continue
            step = MAX_LINE - CHUNK_OVERLAP
            for i in range(0, min(len(line), step * MAX_CHUNKS), step):
                yield line[i : i + MAX_LINE]


def _image_name(value: object) -> str:
    if isinstance(value, dict):
        value = value.get("name") or value.get("image")
    return value.strip() if isinstance(value, str) else ""


def image_risk(image: str) -> Severity | None:
    """Image without a digest: no tag / `latest` is medium, with a tag low. Variables (`$X`) are not evaluated."""
    if not image or "$" in image or "@sha256:" in image:
        return None
    last = image.rsplit("/", 1)[-1]
    tag = last.split(":", 1)[1] if ":" in last else ""
    return Severity.MEDIUM if tag in ("", "latest") else Severity.LOW


# bash `[[ … ]]` (#273): a variable inside is not word-split or glob-expanded, so it is fine
# without quotes – but only when the test contains nothing that would evaluate the variable's content
# as code: arithmetic (`-eq` etc., `$((…))`, `$[…]`), `-v`/`-R` (array index `a[$(command)]`),
# command or process substitution, or extended `${…}` (the offset in `${X:$VAR}` is arithmetic).
TEST_UNSAFE = re.compile(
    r"\$\(|`|[<>]\(|\$\[|\$\{(?![A-Za-z_][A-Za-z0-9_]*\})"
    r"|(?<!\S)-(?:eq|ne|lt|le|gt|ge|v|R)(?!\S)"
)
TEST_AFTER = frozenset(";&|(")
TEST_AFTER_WORDS = frozenset({"if", "elif", "while", "until", "then", "do", "else", "!", "{"})
TEST_END_FOLLOW = frozenset(" \t;&|)")
MAX_KEYWORDS = 3


def _command_position(line: str, i: int) -> bool:
    """Does a command start at `i` (`[[` is a test, not an argument as in `echo [[ $X ]]`)?"""
    for _depth in range(MAX_KEYWORDS + 1):
        k = i - 1
        while k >= 0 and line[k] in " \t":
            k -= 1
        if k < 0:
            return True
        if k > 0 and line[k - 1] == "\\":
            return False  # `\;` is an ordinary character
        if line[k] in TEST_AFTER:
            return True
        j = k
        while j >= 0 and line[j] not in " \t":
            j -= 1
        if line[j + 1 : k + 1] not in TEST_AFTER_WORDS:
            return False
        i = j + 1  # a keyword (`if [[ … ]]`) must itself be in command position
    return False


def _test_end(line: str, start: int) -> int | None:
    """Index after the `]]` that closes the `[[` at `start` (outside quotes), or None."""
    quote = ""
    i, n = start + 2, len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif (
            ch == "]"
            and line.startswith("]]", i)
            and line[i - 1] in " \t"
            and (i + 2 == n or line[i + 2] in TEST_END_FOLLOW)
        ):
            return i + 2
        i += 1
    return None


def unquoted_vars(line: str) -> list[str]:
    """Untrusted variables that the shell word-splits or evaluates on a script line.

    See `untrusted_expansions`; returns only variable names."""
    return [name for name, _indirect in untrusted_expansions(line)]


def untrusted_expansions(line: str) -> list[tuple[str, bool]]:
    """Untrusted variables outside double quotes (single quotes do not expand): `(name, indirect)`.

    Command substitution (`$( … )`, `` `…` ``) starts a new command line even inside double
    quotes – `"$(echo $VAR)"` word-splits the variable, `"$(echo "$VAR")"` does not. Indirect
    `${!VAR}` (indirect = True) evaluates the variable's content as a name, including an array index
    `a[$(command)]`, so it is a problem even in double quotes. Variables inside a safe
    `[[ … ]]` (see `TEST_UNSAFE`) do not count. Linear: contexts are on a stack (every
    character is processed once) and every character goes through the test-end search at most once."""
    found: list[tuple[str, bool]] = []
    # "cmd" = top-level command line, "sub" = `$( … )`, "bq" = `` `…` ``, "dq"/"sq" = quotes;
    # for command lines the number of unclosed `(` (so `$( (a) )` ends only at the last `)`)
    stack: list[list[Any]] = [["cmd", 0]]
    i, n = 0, len(line)
    scanned_to = 0  # how far the `]]` search has got; no new test is searched for before this point
    while i < n:
        ch = line[i]
        top = stack[-1]
        kind = top[0]
        if kind == "sq":
            if ch == "'":
                stack.pop()
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch == "$":
            if m := INDIRECT_VAR.match(line, i):
                found.append((m.group(1), True))
                i = m.end()
                continue
            if kind != "dq" and (m := UNTRUSTED_VAR.match(line, i)):
                found.append((m.group(1), False))
                i = m.end()
                continue
            if line.startswith("$(", i):
                stack.append(["sub", 0])
                i += 2
                continue
        if ch == "`":
            if kind == "bq":
                stack.pop()
            else:
                stack.append(["bq", 0])
        elif kind == "dq":
            if ch == '"':
                stack.pop()
        elif ch in "'\"":
            stack.append(["sq" if ch == "'" else "dq", 0])
        elif ch == "(":
            top[1] += 1
        elif ch == ")":
            if top[1]:
                top[1] -= 1
            elif kind == "sub":
                stack.pop()
        elif (
            ch == "["
            and i >= scanned_to
            and line.startswith("[[", i)
            and i + 2 < n
            and line[i + 2] in " \t"
            and _command_position(line, i)
        ):
            end = _test_end(line, i)
            scanned_to = n if end is None else end
            if end is not None and not TEST_UNSAFE.search(line, i, end):
                i = end
                continue
        i += 1
    return found


# --- GitLab -------------------------------------------------------------------------------


def _include_entries(value: object) -> list[object]:
    if isinstance(value, list):
        return value
    return [value] if value is not None else []


def _local_include(entry: object) -> str | None:
    if isinstance(entry, str) and not re.match(r"^[a-z][a-z0-9+.-]*://", entry):
        return entry
    if isinstance(entry, dict) and isinstance(entry.get("local"), str):
        return str(entry["local"])
    return None


def _gitlab_files(repo: RepoContext, failed: list[str] | None = None) -> list[CiFile]:
    """`.gitlab-ci.yml` and files from local `include:` (wildcards too, max. 20)."""
    if ".gitlab-ci.yml" not in repo.tracked_files:
        return []
    out: list[CiFile] = []
    queue, seen = [".gitlab-ci.yml"], {".gitlab-ci.yml"}
    tracked = set(repo.tracked_files)
    attempts = 0
    while queue and len(out) < MAX_INCLUDES and attempts < MAX_QUEUE:
        path = queue.pop(0)
        attempts += 1
        ci = _load(repo, path, failed)
        if ci is None:
            continue
        out.append(ci)
        for doc in ci.docs:
            if not isinstance(doc, dict):
                continue
            for entry in _include_entries(doc.get("include")):
                local = _local_include(entry)
                if local is None or "$" in local:
                    continue
                pattern = local.lstrip("/")
                if any(c in pattern for c in "*?["):
                    matches = sorted(f for f in tracked if fnmatch.fnmatch(f, pattern))
                elif pattern in tracked:
                    matches = [pattern]
                else:
                    matches = []
                for match in matches:
                    if match not in seen and len(seen) < MAX_QUEUE:
                        seen.add(match)
                        queue.append(match)
    return out


def gitlab_findings(
    check: Check, repo: RepoContext, failed: list[str] | None = None
) -> list[Finding]:
    out: list[Finding] = []
    for ci in _gitlab_files(repo, failed):
        for doc in ci.docs:
            if isinstance(doc, dict):
                out += _gitlab_doc(check, ci, doc)
    return out


def _gitlab_doc(check: Check, ci: CiFile, doc: dict[Any, Any]) -> list[Finding]:
    out: list[Finding] = []
    for entry in _include_entries(doc.get("include")):
        out += _gitlab_include(check, ci, entry)
    default = doc.get("default") if isinstance(doc.get("default"), dict) else {}
    sections: list[tuple[str, dict[Any, Any]]] = [("(global)", doc)]
    if default:
        sections.append(("default", default))
    sections += [
        (str(name), job)
        for name, job in doc.items()
        if isinstance(job, dict) and str(name) not in GITLAB_KEYWORDS
    ]
    for job, data in sections:
        images = [("image", _image_name(data.get("image")))]
        services = data.get("services")
        if isinstance(services, list):
            images += [("services", _image_name(s)) for s in services]
        for where, image in images:
            sev = image_risk(image)
            if sev is None:
                continue
            out.append(
                check.finding(
                    f"image {image} ({where}) has neither a fixed tag nor a digest · job {job}"
                    if sev is Severity.MEDIUM
                    else f"image {image} ({where}) is not pinned to a digest · job {job}",
                    title="Image without a digest in CI",
                    severity=sev,
                    path=ci.path,
                    line=ci.line_of(image),
                    key=f"image:{ci.path}:{job}:{image}",
                    kind="image-unpinned",
                    fixable=False,
                )
            )
        if job == "(global)":
            continue  # global before_script/after_script is also checked via the default section and jobs
        out += _script_rules(check, ci, job, [data.get(k) for k in SCRIPT_KEYS])
    if any(k in doc for k in ("before_script", "after_script")):
        out += _script_rules(check, ci, "(global)", [doc.get(k) for k in SCRIPT_KEYS[::2]])
    return out


def _gitlab_include(check: Check, ci: CiFile, entry: object) -> list[Finding]:
    what, sev = "", None
    if isinstance(entry, str) and re.match(r"^https?://", entry):
        what, sev = entry, Severity.MEDIUM
    elif isinstance(entry, dict):
        if isinstance(entry.get("remote"), str):
            what, sev = str(entry["remote"]), Severity.MEDIUM
        elif isinstance(entry.get("project"), str):
            ref = str(entry.get("ref") or "")
            what = f"{entry['project']}@{ref}" if ref else str(entry["project"])
            sev = None if SHA_RE.match(ref) else Severity.MEDIUM if not ref else Severity.LOW
        elif isinstance(entry.get("component"), str):
            what = str(entry["component"])
            version = what.rpartition("@")[2] if "@" in what else ""
            sev = (
                None
                if SHA_RE.match(version)
                else Severity.MEDIUM
                if version in ("", "~latest")
                else Severity.LOW
            )
    if sev is None:
        return []
    return [
        check.finding(
            f"include: {what} is not pinned to a commit – the foreign content can change at any time",
            title="Unpinned include in GitLab CI",
            severity=sev,
            path=ci.path,
            line=ci.line_of(what.split("@", 1)[0]),
            key=f"include:{ci.path}:{what}",
            kind="include-unpinned",
            fixable=False,
        )
    ]


def _script_rules(check: Check, ci: CiFile, job: str, scripts: list[object]) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()
    for line in (ln for s in scripts for ln in _lines(ci, s)):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if (cmd := pipe_to_shell(stripped)) and "pipe" not in seen:
            seen.add("pipe")
            out.append(_pipe(check, ci, job, cmd, stripped))
        if echoes_secret(stripped) and "log" not in seen:
            seen.add("log")
            out.append(
                check.finding(
                    f"script prints a secret variable to the log ({stripped[:80]}) · job {job}",
                    title="Secret in the CI log",
                    severity=Severity.MEDIUM,
                    path=ci.path,
                    line=ci.line_of(stripped),
                    key=f"log:{ci.path}:{job}",
                    kind="secret-log",
                    fixable=False,
                )
            )
        found = untrusted_expansions(stripped)
        evaluated = SHELL_EVAL.search(stripped) and UNTRUSTED_VAR.search(stripped)
        if (found or evaluated) and "inject" not in seen:
            seen.add("inject")
            indirect = any(ind for _name, ind in found)
            var = found[0][0] if found else UNTRUSTED_VAR.search(stripped).group(1)  # type: ignore[union-attr]
            if evaluated:
                how = "into eval / sh -c"
            elif indirect:
                how = "as an indirect reference ${!…} (the content is evaluated as code)"
            else:
                how = "without quotes"
            out.append(
                check.finding(
                    f"script inserts ${var} (content chosen by the MR author) {how} · job {job}",
                    title="Untrusted variable in a script",
                    severity=Severity.HIGH if evaluated or indirect else Severity.MEDIUM,
                    path=ci.path,
                    line=ci.line_of(stripped),
                    key=f"inject:{ci.path}:{job}:{var}",
                    kind="injection",
                    fixable=False,
                )
            )
    return out


def _pipe(check: Check, ci: CiFile, job: str, cmd: str, line: str) -> Finding:
    return check.finding(
        f"step downloads a script and runs it right away ({cmd[:80]}) · job {job}",
        title="curl | sh in CI",
        severity=Severity.MEDIUM,
        path=ci.path,
        line=ci.line_of(line),
        key=f"pipe:{ci.path}:{job}:{cmd[:80]}",
        kind="pipe-to-shell",
        fixable=False,
    )


# --- Woodpecker a Drone -------------------------------------------------------------------


def _pipeline_files(repo: RepoContext, failed: list[str] | None = None) -> list[tuple[str, CiFile]]:
    out: list[tuple[str, CiFile]] = []
    for path in repo.tracked_files:
        suffix = PurePosixPath(path).suffix
        if path in (".woodpecker.yml", ".woodpecker.yaml") or (
            path.startswith(".woodpecker/") and path.count("/") == 1 and suffix in (".yml", ".yaml")
        ):
            platform = "Woodpecker"
        elif path in (".drone.yml", ".drone.yaml"):
            platform = "Drone"
        else:
            continue
        if ci := _load(repo, path, failed):
            out.append((platform, ci))
    return out


def _named(value: object) -> list[tuple[str, dict[Any, Any]]]:
    """Steps / services as a list (Drone, new Woodpecker) or a dict (older Woodpecker)."""
    if isinstance(value, dict):
        return [(str(k), v) for k, v in value.items() if isinstance(v, dict)]
    if isinstance(value, list):
        return [(str(v.get("name") or i), v) for i, v in enumerate(value, 1) if isinstance(v, dict)]
    return []


def _has_secrets(ci: CiFile, step: dict[Any, Any]) -> bool:
    return (
        any("from_secret" in s for s in _strings(ci, step.get("settings")))
        or any("from_secret" in s for s in _strings(ci, step.get("environment")))
        or bool(step.get("secrets"))
    )


def pipeline_findings(
    check: Check, repo: RepoContext, failed: list[str] | None = None
) -> list[Finding]:
    out: list[Finding] = []
    for platform, ci in _pipeline_files(repo, failed):
        for doc in ci.docs:
            if not isinstance(doc, dict):
                continue
            steps = _named(doc.get("steps")) or _named(doc.get("pipeline"))
            items = [("step", n, s) for n, s in steps] + [
                ("service", n, s) for n, s in _named(doc.get("services"))
            ]
            for kind, name, step in items:
                out += _pipeline_step(check, ci, platform, kind, name, step)
    return out


def _pipeline_step(
    check: Check, ci: CiFile, platform: str, kind: str, name: str, step: dict[Any, Any]
) -> list[Finding]:
    out: list[Finding] = []
    label = "step" if kind == "step" else "service"
    image = _image_name(step.get("image"))
    plugin = "settings" in step
    sev = image_risk(image)
    if sev is Severity.LOW and plugin and _has_secrets(ci, step):
        sev = (
            Severity.MEDIUM
        )  # the plugin receives secrets – the author can move the tag at any time
    if sev is not None:
        out.append(
            check.finding(
                (
                    "{platform}: plugin {image} is not pinned to a digest · step {name}"
                    if plugin
                    else "{platform}: image {image} is not pinned to a digest · {kind} {name}"
                ).format(platform=platform, image=image, kind=label, name=name),
                title="Image without a digest in CI",
                severity=sev,
                path=ci.path,
                line=ci.line_of(image),
                key=f"image:{ci.path}:{name}:{image}",
                kind="image-unpinned",
                fixable=False,
            )
        )
    if step.get("privileged") is True:
        out.append(
            check.finding(
                f"{platform}: {label} {name} runs with privileged: true – the container has full access to the runner",
                title="Privileged container in CI",
                severity=Severity.HIGH,
                path=ci.path,
                line=ci.line_of("privileged"),
                key=f"privileged:{ci.path}:{name}",
                kind="privileged",
                fixable=False,
            )
        )
    for line in _lines(ci, step.get("commands")):
        if cmd := pipe_to_shell(line):
            out.append(_pipe(check, ci, name, cmd, line.strip()))
            break
    return out

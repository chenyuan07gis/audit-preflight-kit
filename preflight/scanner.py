from __future__ import annotations

from dataclasses import asdict, dataclass
import pathlib
import re
from typing import Iterable


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    summary: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


_DELETE_FUNC_RE = re.compile(
    r"DeleteFunc\s*:\s*func\s*\(\s*(\w+)\s+(?:any|interface\{\})\s*\)\s*\{([^}]{1,400})\}",
    re.MULTILINE | re.DOTALL,
)
_NAMESPACE_IF_EMPTY_RE = re.compile(
    r"if\s+(\w+)\.GetNamespace\(\)\s*==\s*\"\"\s*\{\s*\1\.SetNamespace\(",
    re.MULTILINE,
)
_SECUREJOIN_RE = re.compile(r"securejoin\.SecureJoin\(")
_PLAIN_OS_OPEN_RE = re.compile(r"\bos\.Open\(")
_DOT_SEGMENT_PREFIX_RE = re.compile(
    r"\.lstrip\(\"/\"\).{0,220}?\.startswith\([\"']workspaces/",
    re.MULTILINE | re.DOTALL,
)
_STREAMING_BALANCE_RE = re.compile(
    r"block\.timestamp\s*-\s*\w+LastPaid.{0,260}?\.balanceOf\(address\(this\)\)",
    re.MULTILINE | re.DOTALL,
)


def _line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def scan_text(text: str, filename: str) -> list[Finding]:
    findings: list[Finding] = []
    suffix = pathlib.Path(filename).suffix.lower()

    if suffix == ".go":
        for m in _DELETE_FUNC_RE.finditer(text):
            arg_name, body = m.group(1), m.group(2)
            if f"{arg_name}.(*" in body and "DeletedFinalStateUnknown" not in body:
                findings.append(
                    Finding(
                        rule_id="GO-K8S-TOMBSTONE",
                        severity="medium",
                        path=filename,
                        line=_line_number(text, m.start()),
                        summary="DeleteFunc asserts concrete pointer type without unwrapping cache.DeletedFinalStateUnknown",
                    )
                )
        for m in _NAMESPACE_IF_EMPTY_RE.finditer(text):
            findings.append(
                Finding(
                    rule_id="GO-K8S-SUBRESOURCE-NS",
                    severity="high",
                    path=filename,
                    line=_line_number(text, m.start()),
                    summary="Request-body metadata.namespace preserved when non-empty; verify subresource enforces path namespace",
                )
            )
        if _SECUREJOIN_RE.search(text) and _PLAIN_OS_OPEN_RE.search(text) and "OpenRoot(" not in text:
            m = _SECUREJOIN_RE.search(text)
            assert m is not None
            findings.append(
                Finding(
                    rule_id="GO-HOST-JOIN-OPEN",
                    severity="high",
                    path=filename,
                    line=_line_number(text, m.start()),
                    summary="User-space SecureJoin paired with os.Open without os.OpenRoot confinement",
                )
            )

    elif suffix == ".py":
        for m in _DOT_SEGMENT_PREFIX_RE.finditer(text):
            snippet = m.group(0)
            if '!= "."' not in snippet and "not in (" not in snippet:
                findings.append(
                    Finding(
                        rule_id="PY-DOT-SEGMENT-PREFIX",
                        severity="high",
                        path=filename,
                        line=_line_number(text, m.start()),
                        summary="Prefix check after lstrip('/') without normalizing '.' segments",
                    )
                )

    elif suffix == ".sol":
        for m in _STREAMING_BALANCE_RE.finditer(text):
            findings.append(
                Finding(
                    rule_id="SOL-REWARD-SNAPSHOT",
                    severity="high",
                    path=filename,
                    line=_line_number(text, m.start()),
                    summary="Elapsed streaming window applied to live token balanceOf(address(this)) without snapshot guard",
                )
            )

    return findings


def scan_directory(
    root: pathlib.Path,
    *,
    exclude_dirs: Iterable[str] = (".git", "node_modules", "vendor", "venv", ".venv"),
) -> list[Finding]:
    excluded = set(exclude_dirs)
    results: list[Finding] = []
    for path in sorted(root.rglob("*")):
        if any(part in excluded for part in path.parts) or not path.is_file():
            continue
        if path.suffix.lower() not in {".go", ".py", ".sol"}:
            continue
        if path.name.endswith("_test.go") or path.name.startswith("test_"):
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(path.relative_to(root))
        results.extend(scan_text(content, rel))
    return results

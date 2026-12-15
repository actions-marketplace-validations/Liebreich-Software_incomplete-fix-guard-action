#!/usr/bin/env python3
"""Deterministic incomplete-fix and security-regression analyzer for pull request diffs.

The analyzer is intentionally local and dependency-free: it parses unified git diffs,
correlates changed lines with sibling source files in the checked-out tree, emits a
Markdown review, and can produce SARIF 2.1.0 for GitHub Code Scanning.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

VERIFY_URL = "https://liebreichsoftware.com/verify/"
NIS2_URL = "https://liebreichsoftware.com/pricing/?plan=nis2-199"
API_PRO_URL = "https://liebreichsoftware.com/pricing/?plan=api-pro-49"
PROJECT_URL = "https://github.com/Liebreich-Software/incomplete-fix-guard-action"
USER_AGENT = "Liebreich-Incomplete-Fix-Guard/1.0.0"
PR_COMMENT_MARKER = "<!-- liebreich-incomplete-fix-guard -->"

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_WEIGHT = {"low": 5, "medium": 15, "high": 30, "critical": 45}
SARIF_LEVEL = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}
SOURCE_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".cs",
    ".go",
    ".rs",
    ".sol",
}

RULE_METADATA: dict[str, dict[str, str]] = {
    "SIBLING_GUARD_GAP": {
        "name": "Security fix without sibling coverage",
        "severity": "high",
        "description": "A guard, sanitizer, authorization check, or accounting safety control was added in one place while a sibling entrypoint in the same module remains unguarded.",
        "remediation": "Apply the same control to every sibling route/handler with equivalent trust exposure, or document why the sibling is unreachable or already protected upstream.",
    },
    "GUARD_REMOVAL": {
        "name": "Security check weakened or removed",
        "severity": "high",
        "description": "A defensive assertion, authorization requirement, validation, ownership check, signer check, or reentrancy guard was deleted without an equivalent replacement.",
        "remediation": "Restore the invariant or replace it with an explicitly stronger check in the same trust boundary; add a regression test that fails without it.",
    },
    "AUTH_FILTER_BYPASS": {
        "name": "Authentication or boundary filter compares raw input",
        "severity": "high",
        "description": "Authentication headers, redirect URIs, origins, scopes, roles, or paths are compared by raw equality, prefix, or substring matching without canonicalization or boundary validation.",
        "remediation": "Canonicalize first (case, encoding, URL parsing, path normalization), then compare exact allowlisted values or enforce a complete boundary match.",
    },
    "ROUNDING_ASYMMETRY": {
        "name": "Accounting math uses truncating division asymmetrically",
        "severity": "high",
        "description": "Fee, collateral, share, debt, reward, or balance math performs floor/truncating division without an explicit rounding direction or conservation invariant.",
        "remediation": "Choose the rounding direction that favors the protocol/user safety invariant, use a checked ceiling division where required, and assert conservation of assets or debt.",
    },
    "EXCLUSION_LEAK_RISK": {
        "name": "Sensitive-field exclusion is not propagated",
        "severity": "medium",
        "description": "A redaction/exclusion/filter/projection control was introduced near a serialization, query, response, or cache-key path that does not visibly use the same control.",
        "remediation": "Route all serializers, projections, cache keys, logs, and responses through the same deny-by-default redaction or projection helper.",
    },
    "SECURITY_FIX_NO_REGRESSION_TEST": {
        "name": "Security fix lacks a regression test",
        "severity": "medium",
        "description": "The pull request is explicitly security/authentication/bypass related and changes production code, but no test file is added or updated.",
        "remediation": "Add a regression test that reproduces the original bypass and proves the fixed boundary, including at least one negative control.",
    },
}

CHECK_RE = re.compile(
    r"\b(assert|require|ensure|authorize|validate|verify|check_[A-Za-z0-9_]+|onlyOwner|nonReentrant|is_signer)\b",
    re.IGNORECASE,
)
GUARD_KEYWORD_RE = re.compile(
    r"(auth\w*|role\w*|scope\w*|permission\w*|exclude\w*|canonical\w*|saniti[sz]e\w*|path\w*|redirect\w*|ssrf|origin\w*|nonce\w*|signature\w*|owner\w*|reentran\w*|transactional|ceil(?:ing)?)",
    re.IGNORECASE,
)
AUTH_TARGET_RE = re.compile(
    r"(authorization|auth(?:entication|orization)?|bearer|cookie|redirect(?:_uri|uri|url)?|origin|referer|scope|role|permission|claim|path|url|uri|host|header|returnurl|callback)",
    re.IGNORECASE,
)
PREFIX_OR_SUBSTRING_RE = re.compile(
    r"(\.startsWith\s*\(|\.startswith\s*\(|starts_with\s*\(|\.contains\s*\(|\.includes\s*\(|contains\s*\(|\.endsWith\s*\(|\.endswith\s*\()",
    re.IGNORECASE,
)
EQUALITY_RE = re.compile(r"(?<![=!<>])(?:==|===)(?![=])|\.equals\s*\(", re.IGNORECASE)
CANONICALIZATION_RE = re.compile(
    r"(canonical|normaliz|lower\s*\(|lowercase\s*\(|tolowercase\s*\(|urlparse|urllib\.parse|new\s+URL\s*\(|URL\.parse|url\.parse|path\.normpath|filepath\.Clean|path\.clean|fullmatch|allowlist|whitelist|\bcasefold\s*\()",
    re.IGNORECASE,
)
ACCOUNTING_RE = re.compile(
    r"(fee|collateral|share|debt|interest|amount|payout|withdraw|deposit|mint|burn|borrow|liquidat|reward|principal|balance|asset|supply|stake|slippage|reserve)",
    re.IGNORECASE,
)
SAFE_ROUNDING_RE = re.compile(
    r"(ceil|ceiling|div_ceil|mul_div_up|round_up|rounding::up|checked_div_ceil|conservation|invariant|assert\s*\([^\n]*(?:total|sum|conserv)|\+\s*[A-Za-z_][A-Za-z0-9_.]*\s*-\s*1\s*\))",
    re.IGNORECASE,
)
EXCLUSION_RE = re.compile(r"\b(exclude\w*|redact\w*|mask\w*|omit\w*|filter\w*|projection\w*)\b", re.IGNORECASE)
SINK_RE = re.compile(
    r"(json\.dumps|json\.marshal|jsonserializer\.serialize|json\.stringify|serde_json::|serialize\s*\(|serializer\s*\(|select\s+.+\s+from|projection|cache[_-]?key|redis\.set|response\.json|return\s+(?:json|Json|user|account|record)|\brender\s*\()",
    re.IGNORECASE,
)
SAFE_SERIALIZER_RE = re.compile(r"(safe|public|redact|sanitize|mask|omit|filter|exclude|projection)", re.IGNORECASE)
SECURITY_FIX_STRONG_RE = re.compile(
    r"\b(cve-\d{4}-\d{4,7}|ghsa-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|vuln(?:erability)?\w*|bypass\w*|security|auth\w*|harden\w*|saniti[sz]e\w*|reentran\w*)\b",
    re.IGNORECASE,
)
FIX_WORD_RE = re.compile(r"\bfix(?:e[sd])?\b", re.IGNORECASE)
TEST_BASENAME_RE = re.compile(
    r"(^test_.*|^test[A-Z0-9_].*|.*_test|.*\.test|.*\.spec|^tests?)\.(py|js|jsx|ts|tsx|cs|go|rs|sol)$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class DiffLine:
    kind: str
    content: str
    old_lineno: int | None
    new_lineno: int | None
    hunk_index: int


@dataclass
class FileDiff:
    old_path: str
    path: str
    lines: list[DiffLine] = field(default_factory=list)
    is_new: bool = False
    is_deleted: bool = False

    @property
    def extension(self) -> str:
        return Path(self.path).suffix.lower()

    @property
    def added(self) -> list[DiffLine]:
        return [line for line in self.lines if line.kind == "+"]

    @property
    def removed(self) -> list[DiffLine]:
        return [line for line in self.lines if line.kind == "-"]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    message: str
    evidence: str
    remediation: str

    def key(self) -> tuple[str, str, int, str]:
        return (self.rule_id, self.path, self.line, self.evidence.strip())


@dataclass
class Analysis:
    findings: list[Finding]
    files_changed: int
    production_files_changed: int
    test_files_changed: int
    diff_hash: str
    risk_score: int = 0
    guard_score: int = 100
    status: str = "pass"
    failure_reasons: list[str] = field(default_factory=list)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {name: 0 for name in SEVERITY_ORDER}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts


@dataclass(frozen=True)
class Endpoint:
    path: str
    line: int
    name: str
    text: str


def strip_git_prefix(raw: str) -> str:
    value = raw.strip()
    if value == "/dev/null":
        return value
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    if value.startswith("a/") or value.startswith("b/"):
        return value[2:]
    return value


def parse_unified_diff(diff_text: str) -> list[FileDiff]:
    files: list[FileDiff] = []
    current: FileDiff | None = None
    in_hunk = False
    old_pos = 0
    new_pos = 0
    hunk_index = -1

    for raw in diff_text.splitlines():
        if raw.startswith("diff --git "):
            parts = raw.split()
            old = strip_git_prefix(parts[2]) if len(parts) > 2 else ""
            new = strip_git_prefix(parts[3]) if len(parts) > 3 else old
            current = FileDiff(old_path=old, path=new)
            files.append(current)
            in_hunk = False
            hunk_index = -1
            continue
        if current is None:
            continue
        if raw.startswith("--- "):
            current.old_path = strip_git_prefix(raw[4:])
            continue
        if raw.startswith("+++ "):
            new_path = strip_git_prefix(raw[4:])
            current.path = new_path if new_path != "/dev/null" else current.old_path
            current.is_new = current.old_path == "/dev/null"
            current.is_deleted = new_path == "/dev/null"
            continue
        hunk = re.match(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@", raw)
        if hunk:
            old_pos = int(hunk.group(1))
            new_pos = int(hunk.group(2))
            hunk_index += 1
            in_hunk = True
            continue
        if not in_hunk or raw.startswith("\\ No newline"):
            continue
        if raw.startswith("+"):
            current.lines.append(DiffLine("+", raw[1:], None, new_pos, hunk_index))
            new_pos += 1
        elif raw.startswith("-"):
            current.lines.append(DiffLine("-", raw[1:], old_pos, max(1, new_pos), hunk_index))
            old_pos += 1
        elif raw.startswith(" ") or raw == "":
            content = raw[1:] if raw.startswith(" ") else ""
            current.lines.append(DiffLine(" ", content, old_pos, new_pos, hunk_index))
            old_pos += 1
            new_pos += 1
    return [fd for fd in files if fd.lines or fd.path]


def is_test_path(path: str) -> bool:
    normalized = path.replace("\\", "/").lower()
    parts = [part for part in normalized.split("/") if part]
    name = parts[-1] if parts else normalized
    if any(part in {"test", "tests", "testing", "__tests__", "spec", "specs", "fixtures"} for part in parts[:-1]):
        return True
    return bool(TEST_BASENAME_RE.match(name))


def is_source_path(path: str) -> bool:
    return Path(path).suffix.lower() in SOURCE_EXTENSIONS


def production_file_diffs(files: Iterable[FileDiff]) -> list[FileDiff]:
    return [fd for fd in files if is_source_path(fd.path) and not is_test_path(fd.path) and not fd.is_deleted]


def normalize_code(line: str) -> str:
    no_strings = re.sub(r"(['\"])(?:\\.|(?!\1).)*\1", "", line)
    return re.sub(r"[^a-z0-9_]+", "", no_strings.lower())


def strip_strings(line: str) -> str:
    return re.sub(r"(['\"])(?:\\.|(?!\1).)*\1", '""', line)


def strip_comments(line: str, extension: str) -> str:
    if extension == ".py":
        return line.split("#", 1)[0]
    if extension == ".sol" or extension in {".js", ".jsx", ".ts", ".tsx", ".cs", ".go", ".rs"}:
        return line.split("//", 1)[0]
    return line


def meaningful_words(text: str) -> set[str]:
    stop = {
        "assert",
        "require",
        "ensure",
        "authorize",
        "validate",
        "verify",
        "check",
        "true",
        "false",
        "null",
        "none",
        "self",
        "this",
        "return",
        "user",
        "request",
        "ctx",
        "context",
        "account",
        "msg",
        "sender",
        "tx",
        "transaction",
        "amount",
        "value",
    }
    return {w.lower() for w in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", text) if w.lower() not in stop}


def security_group(text: str) -> set[str]:
    low = text.lower()
    groups: set[str] = set()
    if re.search(r"auth|role|scope|permission|owner|onlyowner", low):
        groups.add("access")
    if re.search(r"canonical|sanitiz|validate|path|ssrf|normalize", low):
        groups.add("canonicalization")
    if re.search(r"redirect|origin|referer|callback", low):
        groups.add("web-boundary")
    if re.search(r"nonce|signature|signer", low):
        groups.add("crypto-replay")
    if re.search(r"reentran|nonreentrant", low):
        groups.add("reentrancy")
    if re.search(r"transactional", low):
        groups.add("transactional")
    if re.search(r"ceil(?:ing)?", low):
        groups.add("rounding")
    if re.search(r"exclude|redact|mask|omit|filter|projection", low):
        groups.add("exclusion")
    return groups


def make_finding(rule_id: str, path: str, line: int, message: str, evidence: str) -> Finding:
    meta = RULE_METADATA[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=meta["severity"],
        path=path,
        line=max(1, int(line or 1)),
        message=message,
        evidence=evidence.strip()[:240],
        remediation=meta["remediation"],
    )


def detect_guard_removals(files: list[FileDiff]) -> list[Finding]:
    findings: list[Finding] = []
    for fd in production_file_diffs(files):
        normalized_added = {normalize_code(line.content) for line in fd.added}
        enforcement_added = [
            line
            for line in fd.added
            if CHECK_RE.search(strip_comments(line.content, fd.extension))
            or is_probable_guard_application(strip_comments(line.content, fd.extension))
        ]
        enforcement_text = "\n".join(line.content for line in enforcement_added)
        enforcement_words = meaningful_words(enforcement_text)
        enforcement_groups = security_group(enforcement_text)
        for removed in fd.removed:
            code = strip_comments(removed.content, fd.extension)
            if not CHECK_RE.search(code):
                continue
            normalized_removed = normalize_code(code)
            removed_words = meaningful_words(code)
            removed_groups = security_group(code)
            equivalent = bool(normalized_removed and normalized_removed in normalized_added)
            if not equivalent and removed_words and removed_words & enforcement_words:
                equivalent = True
            if not equivalent and removed_groups and removed_groups & enforcement_groups:
                equivalent = any(
                    abs(other.hunk_index - removed.hunk_index) <= 1 for other in enforcement_added
                )
            if equivalent:
                continue
            findings.append(
                make_finding(
                    "GUARD_REMOVAL",
                    fd.path,
                    removed.new_lineno or 1,
                    "A defensive check was deleted and no equivalent replacement is visible in the changed lines.",
                    f"-{removed.content.strip()}",
                )
            )
    return findings


def hunk_context(fd: FileDiff, target: DiffLine, radius: int = 7) -> str:
    rows = [
        line.content
        for line in fd.lines
        if line.hunk_index == target.hunk_index and line.kind in {"+", " "}
    ]
    if not rows:
        return target.content
    positions = [
        index
        for index, row in enumerate(fd.lines)
        if row.hunk_index == target.hunk_index and row.kind in {"+", " "}
    ]
    target_position = 0
    for pos, index in enumerate(positions):
        if fd.lines[index] is target:
            target_position = pos
            break
    start = max(0, target_position - radius)
    end = min(len(rows), target_position + radius + 1)
    return "\n".join(rows[start:end])


def detect_auth_filter_bypasses(files: list[FileDiff], repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for fd in production_file_diffs(files):
        for line in fd.added:
            code = strip_comments(line.content, fd.extension)
            if not AUTH_TARGET_RE.search(code):
                continue
            weak_kind = None
            if PREFIX_OR_SUBSTRING_RE.search(code):
                weak_kind = "prefix/substring matching"
            elif EQUALITY_RE.search(strip_strings(code)):
                weak_kind = "raw string equality"
            if weak_kind is None:
                continue
            context = hunk_context(fd, line)
            file_text = read_repo_file(repo_root, fd.path, max_chars=120_000) or ""
            nearby_file_text = file_context_window(file_text, line.new_lineno or 1, radius=12)
            if CANONICALIZATION_RE.search(context) or CANONICALIZATION_RE.search(nearby_file_text):
                continue
            severity_message = (
                "Raw redirect/origin/authority comparison can be bypassed through casing, encoding, trailing delimiters, or lookalike prefixes."
                if re.search(r"redirect|origin|referer|callback|host|uri|url", code, re.IGNORECASE)
                else "Raw authorization, role, scope, claim, or path comparison lacks canonicalization and a complete boundary check."
            )
            findings.append(
                make_finding(
                    "AUTH_FILTER_BYPASS",
                    fd.path,
                    line.new_lineno or 1,
                    f"Security-sensitive input is accepted through {weak_kind} without canonicalization or boundary validation. {severity_message}",
                    line.content.strip(),
                )
            )
    return findings


def has_division_operation(code: str, extension: str) -> bool:
    scrubbed = strip_strings(strip_comments(code, extension))
    if re.search(r"\bchecked_mul_div\s*\(", scrubbed):
        return "_up" not in scrubbed and "ceil" not in scrubbed.lower()
    if extension == ".py" and "//" in scrubbed:
        return True
    return bool(re.search(r"(?<![:/])/(?![/*=])", scrubbed))


def detect_rounding_asymmetry(files: list[FileDiff], repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for fd in production_file_diffs(files):
        for line in fd.added:
            code = strip_comments(line.content, fd.extension)
            if not ACCOUNTING_RE.search(code) or not has_division_operation(code, fd.extension):
                continue
            context = hunk_context(fd, line, radius=9)
            file_text = read_repo_file(repo_root, fd.path, max_chars=120_000) or ""
            nearby_file_text = file_context_window(file_text, line.new_lineno or 1, radius=14)
            if SAFE_ROUNDING_RE.search(context) or SAFE_ROUNDING_RE.search(nearby_file_text):
                continue
            findings.append(
                make_finding(
                    "ROUNDING_ASYMMETRY",
                    fd.path,
                    line.new_lineno or 1,
                    "Accounting arithmetic uses truncating division, but neither an explicit rounding direction nor a balance-conservation invariant is visible.",
                    line.content.strip(),
                )
            )
    return findings


def detect_exclusion_leaks(files: list[FileDiff]) -> list[Finding]:
    findings: list[Finding] = []
    for fd in production_file_diffs(files):
        exclusion_lines = [line for line in fd.added if EXCLUSION_RE.search(strip_comments(line.content, fd.extension))]
        if not exclusion_lines:
            continue
        guard_names: set[str] = set()
        guarded_symbols: set[str] = set()
        for line in exclusion_lines:
            guard_names.update(match.group(0).lower() for match in EXCLUSION_RE.finditer(line.content))
            assignment = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)", line.content)
            if assignment:
                guarded_symbols.add(assignment.group(1).lower())
        seen_sinks: set[tuple[int, str]] = set()
        for trigger in exclusion_lines:
            rows = [
                row
                for row in fd.lines
                if row.hunk_index == trigger.hunk_index and row.kind in {"+", " "}
            ]
            for row in rows:
                if row is trigger:
                    continue
                code = strip_comments(row.content, fd.extension)
                if not SINK_RE.search(code):
                    continue
                normalized = code.lower()
                if (
                    SAFE_SERIALIZER_RE.search(code)
                    or any(name in normalized for name in guard_names)
                    or any(re.search(rf"\b{re.escape(symbol)}\b", normalized) for symbol in guarded_symbols)
                ):
                    continue
                key = (row.new_lineno or 1, normalize_code(code))
                if key in seen_sinks:
                    continue
                seen_sinks.add(key)
                findings.append(
                    make_finding(
                        "EXCLUSION_LEAK_RISK",
                        fd.path,
                        row.new_lineno or trigger.new_lineno or 1,
                        "A nearby serialization, query, response, or cache-key path does not visibly reuse the newly added redaction/exclusion control.",
                        row.content.strip(),
                    )
                )
    return findings


def security_fix_signal(diff_text: str, commit_text: str) -> bool:
    combined = f"{commit_text}\n{diff_text}"
    if SECURITY_FIX_STRONG_RE.search(commit_text):
        return True
    if re.search(r"\b(cve-\d{4}-\d{4,7}|ghsa-|vuln\w*|bypass\w*)\b", combined, re.IGNORECASE):
        return True
    if FIX_WORD_RE.search(combined):
        for match in FIX_WORD_RE.finditer(combined):
            window = combined[max(0, match.start() - 100) : match.end() + 100]
            if SECURITY_FIX_STRONG_RE.search(window):
                return True
    return False


def detect_missing_regression_test(files: list[FileDiff], diff_text: str, commit_text: str) -> list[Finding]:
    prod = production_file_diffs(files)
    if not prod or not security_fix_signal(diff_text, commit_text):
        return []
    tests_changed = any(is_test_path(fd.path) for fd in files if fd.added or fd.removed)
    if tests_changed:
        return []
    first_line = next((line.new_lineno or 1 for line in prod[0].added), 1)
    return [
        make_finding(
            "SECURITY_FIX_NO_REGRESSION_TEST",
            prod[0].path,
            first_line,
            "The change is explicitly security/authentication/bypass related and modifies production code, but the diff contains no added or updated regression test file.",
            "production security fix without test file changes",
        )
    ]


def read_repo_file(repo_root: Path, rel_path: str, max_chars: int = 200_000) -> str | None:
    if rel_path in {"", "/dev/null"} or ".." in Path(rel_path).parts:
        return None
    path = repo_root / rel_path
    try:
        if not path.is_file():
            return None
        return path.read_text(encoding="utf-8", errors="replace")[:max_chars]
    except (OSError, UnicodeError):
        return None


def file_context_window(text: str, line_number: int, radius: int) -> str:
    if not text:
        return ""
    lines = text.splitlines()
    start = max(0, line_number - radius - 1)
    end = min(len(lines), line_number + radius)
    return "\n".join(lines[start:end])


def is_probable_guard_application(line: str) -> bool:
    code = line.strip()
    if not GUARD_KEYWORD_RE.search(code):
        return False
    low = code.lower()
    if low.startswith(("@", "[")) or low.startswith("#["):
        return True
    if re.search(r"\b(if|assert|require|ensure|validate|verify|check|enforce|middleware|interceptor|guard|depends|use|onlyowner|nonreentrant)\b", low):
        return True
    return bool(
        re.search(
            r"(auth|permission|role|scope|sanitiz|canonical|nonce|signature|owner|reentran|exclude|redact|mask|omit|filter|transactional|ceil)",
            low,
        )
        and re.search(r"[A-Za-z_][A-Za-z0-9_:.]*\s*\(", code)
    )


def contiguous_attribute_start(lines: list[str], index: int) -> int:
    start = index
    while start > 0:
        prev = lines[start - 1].strip()
        if prev.startswith(("@", "[", "#[")) or prev.startswith("#["):
            start -= 1
            continue
        break
    return start


def capture_python_block(lines: list[str], index: int, start: int) -> str:
    def_index = index
    if not re.match(r"\s*(?:async\s+)?def\b", lines[index]):
        for probe in range(index + 1, min(len(lines), index + 8)):
            if re.match(r"\s*(?:async\s+)?def\b", lines[probe]):
                def_index = probe
                break
    base_indent = len(lines[def_index]) - len(lines[def_index].lstrip())
    end = def_index + 1
    while end < len(lines) and end < def_index + 120:
        row = lines[end]
        if row.strip():
            indent = len(row) - len(row.lstrip())
            if indent <= base_indent and re.match(r"\s*(?:async\s+def|def|class|@)\b", row):
                break
        end += 1
    return "\n".join(lines[start:end])


def capture_brace_block(lines: list[str], index: int, start: int) -> str:
    collected: list[str] = []
    depth = 0
    saw_brace = False
    end = index
    while end < len(lines) and end < index + 130:
        row = lines[end]
        collected.append(row)
        scrubbed = strip_strings(row.split("//", 1)[0])
        depth += scrubbed.count("{") - scrubbed.count("}")
        saw_brace = saw_brace or "{" in scrubbed
        if saw_brace and depth <= 0 and end > index:
            break
        if not saw_brace and end - index >= 30:
            break
        end += 1
    return "\n".join(lines[start:index] + collected)


ROUTE_ATTR_RE = re.compile(
    r"(@(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:get|post|put|delete|patch|route|controller|usemiddleware)\b|\[(?:HttpGet|HttpPost|HttpPut|HttpDelete|HttpPatch|Route)\b|#\[(?:get|post|put|delete|patch|route)\b)",
    re.IGNORECASE,
)


def endpoint_candidate(line: str, extension: str) -> tuple[bool, str]:
    stripped = line.strip()
    low = stripped.lower()
    if extension == ".py":
        match = re.match(r"(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)", stripped)
        if match and ("request" in match.group(2).lower() or match.group(1).lower().startswith(("handle_", "process_"))):
            return True, match.group(1)
    if extension in {".js", ".jsx", ".ts", ".tsx"}:
        route = re.search(r"\b(?:router|app|server)\.(get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)", stripped, re.IGNORECASE)
        if route:
            return True, f"{route.group(1).upper()} {route.group(2)}"
        func = re.search(r"(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)", stripped)
        if func and re.search(r"\b(req|request|ctx|context)\b", func.group(2), re.IGNORECASE):
            return True, func.group(1)
    if extension == ".cs":
        method = re.search(r"\b(?:public|internal|protected)\s+(?:async\s+)?[\w<>,.\[\]? ]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", stripped)
        if method and re.search(r"(Request|HttpContext|CancellationToken)", stripped):
            return True, method.group(1)
    if extension == ".go":
        fn = re.match(r"func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)", stripped)
        if fn and re.search(r"(http\.ResponseWriter|\*http\.Request|gin\.Context|echo\.Context|fiber\.Ctx)", fn.group(2)):
            return True, fn.group(1)
    if extension == ".rs":
        fn = re.search(r"\bpub(?:\([^)]*\))?\s+(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)", stripped)
        if fn and re.search(r"(Request|HttpRequest|Json<|web::|State<|Extension<)", fn.group(2)):
            return True, fn.group(1)
    if extension == ".sol":
        fn = re.search(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*([^\{]*)", stripped)
        if fn and re.search(r"\b(external|public)\b", fn.group(2)):
            return True, fn.group(1)
    if ROUTE_ATTR_RE.search(stripped):
        name = re.sub(r"\W+", " ", stripped).strip() or "attributed route"
        return True, name
    if "handlefunc" in low or re.search(r"\b(?:use|route)\s*\(['\"]/", stripped):
        return True, stripped[:60]
    return False, ""


def scan_endpoints(path: str, text: str) -> list[Endpoint]:
    extension = Path(path).suffix.lower()
    lines = text.splitlines()
    endpoints: list[Endpoint] = []
    for idx, row in enumerate(lines):
        candidate, name = endpoint_candidate(row, extension)
        if not candidate:
            continue
        start = contiguous_attribute_start(lines, idx)
        if extension == ".py":
            block = capture_python_block(lines, idx, start)
        else:
            block = capture_brace_block(lines, idx, start)
        endpoints.append(Endpoint(path=path, line=idx + 1, name=name, text=block))
    return endpoints


def sibling_source_files(repo_root: Path, fd: FileDiff) -> list[str]:
    extension = fd.extension
    if extension not in SOURCE_EXTENSIONS:
        return []
    base = Path(fd.path).parent
    if str(base) in {"", "."}:
        directory = repo_root
    else:
        if ".." in base.parts:
            return []
        directory = repo_root / base
    candidates: list[str] = []
    if (repo_root / fd.path).is_file():
        candidates.append(fd.path)
    try:
        if directory.is_dir():
            for child in sorted(directory.iterdir()):
                if len(candidates) >= 40:
                    break
                if not child.is_file() or child.suffix.lower() != extension:
                    continue
                rel = child.relative_to(repo_root).as_posix()
                if rel not in candidates and not is_test_path(rel):
                    candidates.append(rel)
    except (OSError, ValueError):
        return candidates
    return candidates[:40]


def detect_sibling_guard_gaps(files: list[FileDiff], repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    seen_endpoint_keys: set[tuple[str, int, str]] = set()
    scanned_files: set[tuple[str, str]] = set()
    for fd in production_file_diffs(files):
        guard_triggers = [
            line
            for line in fd.added
            if is_probable_guard_application(strip_comments(line.content, fd.extension))
        ]
        if not guard_triggers:
            continue
        trigger_groups: set[str] = set()
        for trigger in guard_triggers:
            trigger_groups.update(security_group(trigger.content))
        trigger_key = ",".join(sorted(trigger_groups)) or "guard"
        for rel_path in sibling_source_files(repo_root, fd):
            scan_key = (rel_path, trigger_key)
            if scan_key in scanned_files and rel_path != fd.path:
                continue
            text = read_repo_file(repo_root, rel_path)
            if text is None:
                continue
            scanned_files.add(scan_key)
            for endpoint in scan_endpoints(rel_path, text)[:25]:
                endpoint_groups = security_group(endpoint.text)
                if trigger_groups:
                    missing = sorted(group for group in trigger_groups if group not in endpoint_groups)
                else:
                    missing = [] if endpoint_groups else ["guard"]
                if not missing:
                    continue
                key = (endpoint.path, endpoint.line, ",".join(missing))
                if key in seen_endpoint_keys:
                    continue
                seen_endpoint_keys.add(key)
                findings.append(
                    make_finding(
                        "SIBLING_GUARD_GAP",
                        endpoint.path,
                        endpoint.line,
                        f"Sibling entrypoint '{endpoint.name}' lacks the newly added {', '.join(missing)} guard coverage visible elsewhere in this module.",
                        endpoint.name,
                    )
                )
    return findings


def deduplicate(findings: Iterable[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, int, str]] = set()
    out: list[Finding] = []
    for finding in findings:
        key = finding.key()
        if key in seen:
            continue
        seen.add(key)
        out.append(finding)
    severity_rank = {name: -rank for name, rank in SEVERITY_ORDER.items()}
    return sorted(out, key=lambda f: (severity_rank[f.severity], f.path, f.line, f.rule_id))


def analyze_diff(diff_text: str, repo_root: str | Path = ".", commit_text: str = "") -> Analysis:
    root = Path(repo_root).resolve()
    files = parse_unified_diff(diff_text)
    prod = production_file_diffs(files)
    tests_changed = sum(1 for fd in files if is_test_path(fd.path) and (fd.added or fd.removed))

    findings: list[Finding] = []
    findings.extend(detect_guard_removals(files))
    findings.extend(detect_auth_filter_bypasses(files, root))
    findings.extend(detect_rounding_asymmetry(files, root))
    findings.extend(detect_exclusion_leaks(files))
    findings.extend(detect_missing_regression_test(files, diff_text, commit_text))
    findings.extend(detect_sibling_guard_gaps(files, root))
    findings = deduplicate(findings)

    risk = min(100, sum(SEVERITY_WEIGHT[f.severity] for f in findings))
    return Analysis(
        findings=findings,
        files_changed=len(files),
        production_files_changed=len(prod),
        test_files_changed=tests_changed,
        diff_hash=hashlib.sha256(diff_text.encode("utf-8", errors="replace")).hexdigest(),
        risk_score=risk,
        guard_score=100 - risk,
    )


def apply_fail_policy(analysis: Analysis, fail_on: str, min_score: int) -> Analysis:
    fail_on_normalized = fail_on.strip().lower()
    reasons: list[str] = []
    if fail_on_normalized not in {"never", "none", "off", "false"}:
        threshold = {"any": 1, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(fail_on_normalized)
        if threshold is None:
            raise ValueError(f"Unsupported fail-on value '{fail_on}'. Use never, any, low, medium, high, or critical.")
        hits = [f for f in analysis.findings if SEVERITY_ORDER[f.severity] >= threshold]
        if hits:
            reasons.append(f"{len(hits)} finding(s) meet the '{fail_on_normalized}' severity threshold")
    if analysis.guard_score < min_score:
        reasons.append(f"guard score {analysis.guard_score}/100 is below minimum {min_score}/100")
    analysis.failure_reasons = reasons
    analysis.status = "fail" if reasons else "pass"
    return analysis


def render_markdown(analysis: Analysis, comparison: str = "") -> str:
    counts = analysis.counts_by_severity()
    title = "## Incomplete-Fix Guard"
    lines = [title, ""]
    lines.append(
        f"**Status:** `{analysis.status.upper()}` | **Risk score:** `{analysis.risk_score}/100` "
        f"(higher means more incomplete-fix risk) | **Guard score:** `{analysis.guard_score}/100`"
    )
    lines.append(
        f"**Files:** `{analysis.files_changed}` changed, `{analysis.production_files_changed}` production, `{analysis.test_files_changed}` test | "
        f"**Findings:** critical `{counts['critical']}`, high `{counts['high']}`, medium `{counts['medium']}`, low `{counts['low']}`"
    )
    if comparison:
        lines.append(f"**Comparison:** `{comparison}`")
    lines.append("")
    if analysis.failure_reasons:
        lines.extend(["**Gate failure:** " + "; ".join(analysis.failure_reasons), ""])
    if not analysis.findings:
        lines.extend([
            "No incomplete-fix regression patterns were detected in this diff.",
            "",
            "This is a deterministic heuristic pass, not a proof that the change is secure.",
        ])
    else:
        lines.extend([
            "| Severity | Rule | Location | Finding |",
            "|---|---|---|---|",
        ])
        for finding in analysis.findings:
            message = finding.message.replace("|", "\\|")
            lines.append(
                f"| `{finding.severity}` | `{finding.rule_id}` | `{finding.path}:{finding.line}` | {message} |"
            )
        lines.extend(["", "### Defensive remediation checklist", ""])
        seen_rules: set[str] = set()
        for finding in analysis.findings:
            if finding.rule_id in seen_rules:
                continue
            seen_rules.add(finding.rule_id)
            lines.append(f"- **{finding.rule_id}:** {finding.remediation}")
        lines.extend([
            "- Reproduce the original bypass with a negative regression test before merging.",
            "- Check every sibling route, serializer, projection, cache path, and accounting branch in the same trust boundary — not only the line touched by the fix.",
        ])
    lines.extend([
        "",
        "---",
        (
            "<sub>Deterministic local analysis by Liebreich Software; no source leaves the runner. "
            f"Proof verifier: {VERIFY_URL} · Continuous private audits / EU NIS2 evidence: {NIS2_URL} · API Pro: {API_PRO_URL}</sub>"
        ),
    ])
    return "\n".join(lines) + "\n"


def render_terminal(analysis: Analysis) -> str:
    if not analysis.findings:
        return f"INCOMPLETE_FIX_GUARD_PASS risk_score={analysis.risk_score} findings=0 files={analysis.files_changed}"
    rows = [f"INCOMPLETE_FIX_GUARD_{analysis.status.upper()} risk_score={analysis.risk_score} findings={len(analysis.findings)} files={analysis.files_changed}"]
    for finding in analysis.findings:
        rows.append(
            f"[{finding.severity.upper()}] {finding.rule_id} {finding.path}:{finding.line} — {finding.message} Evidence: {finding.evidence}"
        )
    return "\n".join(rows)


def sarif_uri(path: str) -> str:
    return urllib.parse.quote(path.replace("\\", "/"), safe="/._-~%")


def build_sarif(analysis: Analysis) -> dict[str, Any]:
    rules = []
    for rule_id in sorted({finding.rule_id for finding in analysis.findings} | set(RULE_METADATA)):
        meta = RULE_METADATA[rule_id]
        rules.append(
            {
                "id": rule_id,
                "name": re.sub(r"(?<!^)(?=[A-Z])", " ", meta["name"]).replace("  ", " "),
                "shortDescription": {"text": meta["name"]},
                "fullDescription": {"text": meta["description"]},
                "defaultConfiguration": {"level": SARIF_LEVEL[meta["severity"]]},
                "help": {"text": meta["remediation"], "markdown": f"**Remediation:** {meta['remediation']}"},
                "properties": {"precision": "medium", "problem.severity": meta["severity"]},
            }
        )
    results = []
    for finding in analysis.findings:
        fingerprint = hashlib.sha256(f"{finding.rule_id}:{finding.path}:{finding.line}:{finding.evidence}".encode()).hexdigest()[:32]
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": SARIF_LEVEL[finding.severity],
                "message": {"text": f"{finding.message}\n\nRemediation: {finding.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": sarif_uri(finding.path), "uriBaseId": "SRCROOT"},
                            "region": {"startLine": finding.line, "startColumn": 1},
                        }
                    }
                ],
                "partialFingerprints": {"liebreichIncompleteFixGuard/v1": fingerprint},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Liebreich Incomplete-Fix Guard",
                        "version": "1.0.0",
                        "informationUri": PROJECT_URL,
                        "rules": rules,
                    }
                },
                "results": results,
                "columnKind": "utf16CodeUnits",
            }
        ],
    }


def write_sarif(analysis: Analysis, path: str) -> None:
    target = Path(path)
    if target.parent and str(target.parent) not in {"", "."}:
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(build_sarif(analysis), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def append_file(path: str | None, content: str) -> None:
    if not path:
        return
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(content)
        if not content.endswith("\n"):
            fh.write("\n")


def write_output(key: str, value: object, output_file: str | None = None) -> None:
    target = output_file if output_file is not None else os.environ.get("GITHUB_OUTPUT")
    if target:
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={value}\n")


def parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None or not str(raw).strip():
        return default
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def run_git(repo: Path, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def git_ref_exists(repo: Path, ref: str) -> bool:
    if not ref:
        return False
    return run_git(repo, ["rev-parse", "--verify", "--quiet", ref]).returncode == 0


def event_refs() -> tuple[str, str]:
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    if not event_path or not Path(event_path).is_file():
        return "", ""
    try:
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except Exception:
        return "", ""
    pr = event.get("pull_request")
    if isinstance(pr, dict):
        base = ((pr.get("base") or {}).get("sha") or "") if isinstance(pr.get("base"), dict) else ""
        head = ((pr.get("head") or {}).get("sha") or "") if isinstance(pr.get("head"), dict) else ""
        return str(base), str(head)
    return str(event.get("before") or ""), str(event.get("after") or "")


def resolve_comparison(repo: Path, base_ref: str, head_ref: str) -> tuple[str, str, str]:
    event_base, event_head = event_refs()
    base = base_ref.strip() or event_base
    head = head_ref.strip() or event_head or "HEAD"
    if base and not git_ref_exists(repo, base) and git_ref_exists(repo, f"origin/{base}"):
        base = f"origin/{base}"
    if head and not git_ref_exists(repo, head) and git_ref_exists(repo, f"origin/{head}"):
        head = f"origin/{head}"
    if not base:
        merge_base = run_git(repo, ["merge-base", "HEAD^", "HEAD"])
        base = merge_base.stdout.strip() if merge_base.returncode == 0 and merge_base.stdout.strip() else "HEAD^"
    if not git_ref_exists(repo, base):
        base = "HEAD^" if git_ref_exists(repo, "HEAD^") else "HEAD"
    if not git_ref_exists(repo, head):
        head = "HEAD"
    return base, head, f"{base}...{head}"


def collect_git_diff(repo: Path, base: str, head: str) -> tuple[str, str, str]:
    comparison = f"{base}...{head}"
    diff = run_git(repo, ["diff", "--find-renames", "--unified=40", comparison])
    if diff.returncode != 0:
        comparison = f"{base}..{head}"
        diff = run_git(repo, ["diff", "--find-renames", "--unified=40", comparison])
    if diff.returncode != 0:
        raise RuntimeError(diff.stderr.strip() or "git diff failed")
    log = run_git(repo, ["log", "--format=%H%n%s%n%b%n---END-COMMIT---", f"{base}..{head}", "--"])
    commit_text = log.stdout if log.returncode == 0 else ""
    return diff.stdout, commit_text, comparison


def github_api(method: str, url: str, token: str, payload: dict[str, Any] | None = None, timeout: float = 15.0) -> Any:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}


def detect_pr_number(env: dict[str, str]) -> int | None:
    event_path = (env.get("GITHUB_EVENT_PATH") or "").strip()
    if event_path and Path(event_path).is_file():
        try:
            event = json.loads(Path(event_path).read_text(encoding="utf-8"))
            pr = event.get("pull_request")
            if isinstance(pr, dict) and isinstance(pr.get("number"), int):
                return int(pr["number"])
            if isinstance(event.get("number"), int):
                return int(event["number"])
        except Exception:
            return None
    ref = (env.get("GITHUB_REF") or "").split("/")
    if len(ref) >= 3 and ref[1] == "pull" and ref[2].isdigit():
        return int(ref[2])
    return None


def post_or_update_pr_comment(env: dict[str, str], markdown_body: str) -> bool:
    token = (env.get("INPUT_GITHUB_TOKEN") or env.get("GITHUB_TOKEN") or "").strip()
    repo = (env.get("GITHUB_REPOSITORY") or "").strip()
    pr_number = detect_pr_number(env)
    if not token or not repo or not pr_number:
        return False
    api_base = (env.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")
    body = f"{PR_COMMENT_MARKER}\n{markdown_body}"
    comments_url = f"{api_base}/repos/{repo}/issues/{pr_number}/comments?per_page=100"
    try:
        existing = github_api("GET", comments_url, token, None)
        target_id = None
        if isinstance(existing, list):
            for item in existing:
                if isinstance(item, dict) and PR_COMMENT_MARKER in str(item.get("body") or ""):
                    target_id = item.get("id")
                    break
        if target_id:
            github_api("PATCH", f"{api_base}/repos/{repo}/issues/comments/{target_id}", token, {"body": body})
        else:
            github_api("POST", f"{api_base}/repos/{repo}/issues/{pr_number}/comments", token, {"body": body})
        return True
    except (OSError, urllib.error.URLError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"::warning::Could not post incomplete-fix guard PR comment: {exc}", file=sys.stderr)
        return False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze a PR diff for incomplete security fixes and sibling regressions.")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_WORKSPACE", "."), help="Checked-out repository root")
    parser.add_argument("--base-ref", default=os.environ.get("INPUT_BASE_REF", ""), help="Base git ref/SHA")
    parser.add_argument("--head-ref", default=os.environ.get("INPUT_HEAD_REF", ""), help="Head git ref/SHA")
    parser.add_argument("--diff-file", default="", help="Read a unified diff from a file instead of invoking git")
    parser.add_argument("--commit-text-file", default="", help="Optional file containing PR title and commit messages")
    parser.add_argument("--title", default=os.environ.get("GITHUB_EVENT_NAME", ""), help="Optional PR title/security context")
    parser.add_argument("--sarif", default=os.environ.get("INPUT_SARIF_PATH", "incomplete-fix-guard.sarif"), help="SARIF output path; empty disables")
    parser.add_argument("--summary", default=os.environ.get("GITHUB_STEP_SUMMARY", ""), help="Markdown step summary output path")
    parser.add_argument("--output", default=os.environ.get("GITHUB_OUTPUT", ""), help="GitHub output file")
    parser.add_argument("--fail-on", default=os.environ.get("INPUT_FAIL_ON", "high"), help="never, any, low, medium, high, or critical")
    parser.add_argument("--min-score", type=int, default=int(os.environ.get("INPUT_MIN_SCORE", "80") or "80"), help="Minimum passing guard score (100-risk)")
    parser.add_argument("--comment-pr", default=os.environ.get("INPUT_COMMENT_PR", "false"), help="Post or update a sticky PR comment")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    repo = Path(args.repo).resolve()
    try:
        if args.diff_file:
            diff_text = Path(args.diff_file).read_text(encoding="utf-8", errors="replace")
            commit_text = Path(args.commit_text_file).read_text(encoding="utf-8", errors="replace") if args.commit_text_file else args.title
            base, head, comparison = resolve_comparison(repo, args.base_ref, args.head_ref)
        else:
            base, head, comparison = resolve_comparison(repo, args.base_ref, args.head_ref)
            diff_text, git_commit_text, comparison = collect_git_diff(repo, base, head)
            commit_text = f"{args.title}\n{git_commit_text}"
    except (OSError, RuntimeError) as exc:
        print(f"::error::Unable to obtain diff: {exc}", file=sys.stderr)
        return 2

    analysis = analyze_diff(diff_text, repo_root=repo, commit_text=commit_text)
    try:
        apply_fail_policy(analysis, args.fail_on, args.min_score)
    except ValueError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 2

    markdown = render_markdown(analysis, comparison=comparison)
    print(render_terminal(analysis))
    if args.summary:
        append_file(args.summary, markdown)
    if args.sarif:
        write_sarif(analysis, args.sarif)
    write_output("risk_score", analysis.risk_score, args.output or None)
    write_output("findings_count", len(analysis.findings), args.output or None)
    write_output("status", analysis.status, args.output or None)
    write_output("sarif_path", args.sarif if args.sarif else "", args.output or None)

    if parse_bool(args.comment_pr, default=False):
        post_or_update_pr_comment(dict(os.environ), markdown)
    return 1 if analysis.status == "fail" else 0


if __name__ == "__main__":
    raise SystemExit(main())

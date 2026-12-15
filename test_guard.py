from __future__ import annotations

import difflib
import json
import subprocess
import sys
from pathlib import Path

import pytest

import guard


def unified(path: str, old: str, new: str) -> str:
    body = "\n".join(
        difflib.unified_diff(
            old.splitlines(),
            new.splitlines(),
            fromfile=f"a/{path}",
            tofile=f"b/{path}",
            lineterm="",
        )
    )
    return f"diff --git a/{path} b/{path}\n{body}\n"


def rules(analysis: guard.Analysis) -> set[str]:
    return {finding.rule_id for finding in analysis.findings}


def analyze(diff: str, tmp_path: Path, commit_text: str = "") -> guard.Analysis:
    return guard.analyze_diff(diff, repo_root=tmp_path, commit_text=commit_text)


def test_parse_unified_diff_tracks_paths_and_line_numbers() -> None:
    diff = unified(
        "src/app.py",
        "def a():\n    return 1\n",
        "def a():\n    return 2\n",
    )
    files = guard.parse_unified_diff(diff)
    assert len(files) == 1
    assert files[0].path == "src/app.py"
    added = files[0].added[0]
    removed = files[0].removed[0]
    assert added.content == "    return 2"
    assert added.new_lineno == 2
    assert removed.old_lineno == 2


def test_guard_removal_flags_deleted_signer_check_red(tmp_path: Path) -> None:
    diff = unified(
        "programs/vault.rs",
        "pub fn withdraw() {\n    require(is_signer);\n    transfer();\n}\n",
        "pub fn withdraw() {\n    transfer();\n}\n",
    )
    result = analyze(diff, tmp_path)
    assert "GUARD_REMOVAL" in rules(result)
    finding = next(f for f in result.findings if f.rule_id == "GUARD_REMOVAL")
    assert finding.path == "programs/vault.rs"
    assert finding.severity == "high"


def test_guard_removal_allows_equivalent_replacement_green(tmp_path: Path) -> None:
    diff = unified(
        "programs/vault.rs",
        "pub fn withdraw() {\n    require(is_signer);\n    transfer();\n}\n",
        "pub fn withdraw() {\n    require(is_signer);\n    require(balance >= amount);\n    transfer();\n}\n",
    )
    result = analyze(diff, tmp_path)
    assert "GUARD_REMOVAL" not in rules(result)


def test_guard_removal_not_suppressed_by_unrelated_assignment_red(tmp_path: Path) -> None:
    diff = unified(
        "src/auth.py",
        "def delete(request):\n    assert request.user.is_authenticated\n    remove()\n",
        "def delete(request):\n    user = request.user\n    remove()\n",
    )
    result = analyze(diff, tmp_path)
    assert "GUARD_REMOVAL" in rules(result)


def test_auth_filter_bypass_flags_raw_redirect_prefix_red(tmp_path: Path) -> None:
    diff = unified(
        "web/auth.ts",
        "export function callback(req: Request) {\n  return next();\n}\n",
        "export function callback(req: Request) {\n  if (redirectUri.startsWith('https://example.com')) return next();\n  throw new Error('deny');\n}\n",
    )
    result = analyze(diff, tmp_path)
    assert "AUTH_FILTER_BYPASS" in rules(result)
    finding = next(f for f in result.findings if f.rule_id == "AUTH_FILTER_BYPASS")
    assert "canonicalization" in finding.message


def test_auth_filter_bypass_allows_parsed_canonical_host_green(tmp_path: Path) -> None:
    path = tmp_path / "web/auth.ts"
    path.parent.mkdir(parents=True)
    path.write_text(
        "export function callback(req: Request) {\n"
        "  const parsed = new URL(redirectUri);\n"
        "  if (parsed.host === 'example.com') return next();\n"
        "  throw new Error('deny');\n"
        "}\n"
    )
    diff = unified(
        "web/auth.ts",
        "export function callback(req: Request) {\n  return next();\n}\n",
        path.read_text(),
    )
    result = analyze(diff, tmp_path)
    assert "AUTH_FILTER_BYPASS" not in rules(result)


def test_rounding_asymmetry_flags_truncating_share_math_red(tmp_path: Path) -> None:
    diff = unified(
        "contracts/Vault.sol",
        "function deposit(uint amount) public {\n}\n",
        "function deposit(uint amount) public {\n    uint shares = amount * totalSupply / totalAssets;\n}\n",
    )
    result = analyze(diff, tmp_path)
    assert "ROUNDING_ASYMMETRY" in rules(result)
    finding = next(f for f in result.findings if f.rule_id == "ROUNDING_ASYMMETRY")
    assert finding.line >= 2


def test_rounding_asymmetry_allows_explicit_ceiling_green(tmp_path: Path) -> None:
    diff = unified(
        "contracts/Vault.sol",
        "function deposit(uint amount) public {\n}\n",
        "function deposit(uint amount) public {\n    uint shares = (amount * totalSupply + totalAssets - 1) / totalAssets;\n}\n",
    )
    result = analyze(diff, tmp_path)
    assert "ROUNDING_ASYMMETRY" not in rules(result)


def test_exclusion_leak_flags_adjacent_raw_serializer_red(tmp_path: Path) -> None:
    diff = unified(
        "api/serializers.py",
        "def response(user):\n    return json.dumps(user)\n",
        "def response(user):\n    public_fields = exclude_sensitive(user)\n    return json.dumps(user)\n",
    )
    result = analyze(diff, tmp_path)
    assert "EXCLUSION_LEAK_RISK" in rules(result)
    finding = next(f for f in result.findings if f.rule_id == "EXCLUSION_LEAK_RISK")
    assert "json.dumps" in finding.evidence


def test_exclusion_leak_allows_serializer_using_safe_projection_green(tmp_path: Path) -> None:
    diff = unified(
        "api/serializers.py",
        "def response(user):\n    return json.dumps(user)\n",
        "def response(user):\n    public_fields = exclude_sensitive(user)\n    return json.dumps(public_fields)\n",
    )
    result = analyze(diff, tmp_path)
    assert "EXCLUSION_LEAK_RISK" not in rules(result)


def test_security_fix_without_regression_test_red(tmp_path: Path) -> None:
    diff = unified(
        "src/auth.py",
        "def login(request):\n    return True\n",
        "def login(request):\n    return request.user.is_authenticated\n",
    )
    result = analyze(diff, tmp_path, commit_text="fix auth bypass in login")
    assert "SECURITY_FIX_NO_REGRESSION_TEST" in rules(result)


def test_security_fix_with_updated_regression_test_green(tmp_path: Path) -> None:
    prod = unified(
        "src/auth.py",
        "def login(request):\n    return True\n",
        "def login(request):\n    return request.user.is_authenticated\n",
    )
    test = unified(
        "tests/test_auth.py",
        "def test_login():\n    assert True\n",
        "def test_login():\n    assert login(anonymous) is False\n",
    )
    result = analyze(prod + test, tmp_path, commit_text="fix auth bypass in login")
    assert "SECURITY_FIX_NO_REGRESSION_TEST" not in rules(result)


def write_python_api_fixture(root: Path, users_body: str) -> None:
    api = root / "api"
    api.mkdir(parents=True)
    (api / "admin.py").write_text(
        "def admin_panel(request):\n"
        "    require_auth(request)\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    (api / "users.py").write_text(users_body, encoding="utf-8")


def test_sibling_guard_gap_flags_unguarded_sibling_red(tmp_path: Path) -> None:
    write_python_api_fixture(
        tmp_path,
        "def user_list(request):\n    return {'users': []}\n",
    )
    diff = unified(
        "api/admin.py",
        "def admin_panel(request):\n    return {'ok': True}\n",
        "def admin_panel(request):\n    require_auth(request)\n    return {'ok': True}\n",
    )
    result = analyze(diff, tmp_path)
    sibling = [f for f in result.findings if f.rule_id == "SIBLING_GUARD_GAP"]
    assert sibling
    assert any(f.path == "api/users.py" for f in sibling)
    assert not any(f.path == "api/admin.py" for f in sibling)


def test_sibling_guard_gap_allows_guarded_sibling_green(tmp_path: Path) -> None:
    write_python_api_fixture(
        tmp_path,
        "def user_list(request):\n    require_auth(request)\n    return {'users': []}\n",
    )
    diff = unified(
        "api/admin.py",
        "def admin_panel(request):\n    return {'ok': True}\n",
        "def admin_panel(request):\n    require_auth(request)\n    return {'ok': True}\n",
    )
    result = analyze(diff, tmp_path)
    assert "SIBLING_GUARD_GAP" not in rules(result)


def test_clean_refactor_diff_passes_green(tmp_path: Path) -> None:
    diff = unified(
        "src/formatting.py",
        "def display_name(user):\n    return user.name\n",
        "def display_name(user):\n    return user.name.strip() or 'unknown'\n",
    )
    result = analyze(diff, tmp_path)
    assert result.findings == []
    assert result.risk_score == 0
    assert result.guard_score == 100


def test_sarif_2_1_0_shape_and_result_locations(tmp_path: Path) -> None:
    diff = unified(
        "contracts/Vault.sol",
        "function deposit(uint amount) public {\n}\n",
        "function deposit(uint amount) public {\n    uint shares = amount * totalSupply / totalAssets;\n}\n",
    )
    result = analyze(diff, tmp_path)
    sarif = guard.build_sarif(result)
    assert sarif["version"] == "2.1.0"
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "Liebreich Incomplete-Fix Guard"
    rule_ids = {rule["id"] for rule in driver["rules"]}
    assert "ROUNDING_ASYMMETRY" in rule_ids
    first = sarif["runs"][0]["results"][0]
    assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "contracts/Vault.sol"
    assert first["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


def test_fail_policy_severity_and_score(tmp_path: Path) -> None:
    finding = guard.make_finding("GUARD_REMOVAL", "a.py", 3, "removed", "-assert owner")
    analysis = guard.Analysis([finding], 1, 1, 0, "x", risk_score=30, guard_score=70)
    guard.apply_fail_policy(analysis, "high", 80)
    assert analysis.status == "fail"
    assert len(analysis.failure_reasons) == 2
    analysis2 = guard.Analysis([], 1, 0, 1, "x", risk_score=0, guard_score=100)
    guard.apply_fail_policy(analysis2, "critical", 80)
    assert analysis2.status == "pass"


def test_cli_emits_outputs_summary_and_sarif(tmp_path: Path) -> None:
    diff_path = tmp_path / "change.diff"
    summary_path = tmp_path / "summary.md"
    output_path = tmp_path / "outputs.txt"
    sarif_path = tmp_path / "report.sarif"
    diff_path.write_text(
        unified(
            "src/formatting.py",
            "def display_name(user):\n    return user.name\n",
            "def display_name(user):\n    return user.name.strip() or 'unknown'\n",
        ),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).with_name("guard.py")),
            "--repo",
            str(tmp_path),
            "--diff-file",
            str(diff_path),
            "--summary",
            str(summary_path),
            "--output",
            str(output_path),
            "--sarif",
            str(sarif_path),
        ],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "INCOMPLETE_FIX_GUARD_PASS" in proc.stdout
    outputs = output_path.read_text(encoding="utf-8")
    assert "risk_score=0" in outputs
    assert "findings_count=0" in outputs
    assert "status=pass" in outputs
    assert json.loads(sarif_path.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert "No incomplete-fix regression patterns" in summary_path.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("tests/test_auth.py", True),
        ("src/auth_test.go", True),
        ("src/auth.py", False),
        ("src/__tests__/login.test.ts", True),
    ],
)
def test_test_path_classifier(path: str, expected: bool) -> None:
    assert guard.is_test_path(path) is expected

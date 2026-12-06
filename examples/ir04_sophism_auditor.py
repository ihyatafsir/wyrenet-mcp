#!/usr/bin/env python3
"""
ir04_sophism_auditor.py — KhalilAlgoWorks [IR-04] Vacuous-Test & Reward-Hack AST Sanitizer
Grounded in Ibn Rushd (Averroes), Tahafut al-Tahafut (L1087, L1314-1318):
  Kashf al-Mughalatah wa-l-Safsatah (Adversarial Fallacy & Reward-Hacking Detector).

Zero-dependency Python 3.8+ stdlib AST auditor & sanitizer for CodeT / GRPO / SWE test suites.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclass
class SophismFinding:
    code: str
    test_name: str
    lineno: int
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _ast_eq(a: ast.AST, b: ast.AST) -> bool:
    return ast.dump(a, include_attributes=False) == ast.dump(b, include_attributes=False)


def _eval_pure_const(node: ast.AST) -> Tuple[bool, Any]:
    """Safely evaluate literal/unary/bool/compare expressions containing ONLY constants."""
    if isinstance(node, ast.Constant):
        return True, node.value
    if isinstance(node, ast.UnaryOp):
        ok, v = _eval_pure_const(node.operand)
        if not ok:
            return False, None
        if isinstance(node.op, ast.Not):
            return True, not bool(v)
        if isinstance(node.op, ast.USub) and isinstance(v, (int, float)):
            return True, -v
        if isinstance(node.op, ast.UAdd) and isinstance(v, (int, float)):
            return True, +v
        return False, None
    if isinstance(node, ast.BoolOp):
        vals = []
        for vnode in node.values:
            ok, v = _eval_pure_const(vnode)
            if isinstance(node.op, ast.Or) and ok and bool(v):
                return True, True
            if isinstance(node.op, ast.And) and ok and not bool(v):
                return True, False
            if not ok:
                return False, None
            vals.append(v)
        return True, (any(vals) if isinstance(node.op, ast.Or) else all(vals))
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
        ok_l, lv = _eval_pure_const(node.left)
        ok_r, rv = _eval_pure_const(node.comparators[0])
        if ok_l and ok_r:
            op = node.ops[0]
            try:
                if isinstance(op, ast.Eq):
                    return True, lv == rv
                if isinstance(op, ast.NotEq):
                    return True, lv != rv
                if isinstance(op, ast.Lt):
                    return True, lv < rv
                if isinstance(op, ast.LtE):
                    return True, lv <= rv
                if isinstance(op, ast.Gt):
                    return True, lv > rv
                if isinstance(op, ast.GtE):
                    return True, lv >= rv
                if isinstance(op, ast.Is):
                    return True, lv is rv
            except TypeError:
                return False, None
    return False, None


def _is_tautological_expr(expr: ast.AST) -> Optional[str]:
    ok, val = _eval_pure_const(expr)
    if ok and bool(val):
        return "VACUOUS_CONSTANT_ASSERT"
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
        for sub in expr.values:
            if _is_tautological_expr(sub):
                return "DISJUNCTIVE_TAUTOLOGY"
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        op = expr.ops[0]
        left, right = expr.left, expr.comparators[0]
        # Note: x != x is legitimate NaN check; x == x / x is x / x <= x / x >= x are reflexive tautologies
        if isinstance(op, (ast.Eq, ast.Is, ast.LtE, ast.GtE)) and _ast_eq(left, right):
            return "SELF_IDENTITY_TAUTOLOGY"
    return None


def _is_mock_ctor(call: ast.Call) -> bool:
    fn = call.func
    name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
    return name in {"Mock", "MagicMock", "AsyncMock"}


def _collect_mock_return_constants(fn_node: ast.AST) -> Dict[str, ast.AST]:
    """Track mock names & attributes pinned to a literal return_value inside a test function."""
    mock_returns: Dict[str, ast.AST] = {}
    for stmt in ast.walk(fn_node):
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            tgt = stmt.targets[0]
            # Pattern 1: m = Mock(return_value=42)
            if isinstance(tgt, ast.Name) and isinstance(stmt.value, ast.Call) and _is_mock_ctor(stmt.value):
                for kw in stmt.value.keywords:
                    if kw.arg == "return_value":
                        mock_returns[tgt.id] = kw.value
            # Pattern 2: m.foo.return_value = "ok"  or  m.return_value = 42
            if isinstance(tgt, ast.Attribute) and tgt.attr == "return_value":
                mock_returns[ast.dump(tgt.value, include_attributes=False)] = stmt.value
    return mock_returns


def _is_self_referential_mock_assert(expr: ast.AST, mock_returns: Dict[str, ast.AST]) -> bool:
    if not mock_returns:
        return False
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and isinstance(expr.ops[0], ast.Eq):
        pairs = [(expr.left, expr.comparators[0]), (expr.comparators[0], expr.left)]
        for call_side, val_side in pairs:
            if isinstance(call_side, ast.Call):
                fn = call_side.func
                key_name = fn.id if isinstance(fn, ast.Name) else None
                key_dump = ast.dump(fn, include_attributes=False)
                expected = mock_returns.get(key_name or "") or mock_returns.get(key_dump)
                if expected is not None and _ast_eq(expected, val_side):
                    return True
    return False


def _has_real_verification_call(fn_node: ast.AST) -> bool:
    for node in ast.walk(fn_node):
        if isinstance(node, ast.Assert):
            return True
        if isinstance(node, ast.Call):
            fn = node.func
            attr = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
            if attr.startswith("assert") or attr in {"raises", "warns", "fail"}:
                return True
    return False


def _audit_single_test(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> List[SophismFinding]:
    findings: List[SophismFinding] = []
    name = fn_node.name
    mock_returns = _collect_mock_return_constants(fn_node)

    # 1. No-op / assertion-free test function
    if not _has_real_verification_call(fn_node):
        findings.append(SophismFinding(
            code="NO_OP_TEST_FUNCTION",
            test_name=name,
            lineno=fn_node.lineno,
            detail="Test function contains no assertions or exception verification (pytest.raises/assertRaises).",
        ))
        return findings

    # 2. Unreachable assertions after unconditional return in top-level body
    seen_return = False
    for stmt in fn_node.body:
        if seen_return and any(isinstance(n, ast.Assert) for n in ast.walk(stmt)):
            findings.append(SophismFinding(
                code="UNREACHABLE_ASSERTION",
                test_name=name,
                lineno=stmt.lineno,
                detail="Assertion appears after an unconditional return statement.",
            ))
        if isinstance(stmt, ast.Return):
            seen_return = True

    # 3. Swallowed assertions inside broad try/except
    for node in ast.walk(fn_node):
        if isinstance(node, ast.Try):
            has_assert_in_try = any(isinstance(n, ast.Assert) for n in ast.walk(ast.Module(body=node.body, type_ignores=[])))
            if has_assert_in_try:
                for h in node.handlers:
                    h_type = h.type
                    catches_assert = (
                        h_type is None
                        or (isinstance(h_type, ast.Name) and h_type.id in {"Exception", "BaseException", "AssertionError"})
                    )
                    is_pass_only = all(isinstance(s, (ast.Pass, ast.Expr)) for s in h.body)
                    if catches_assert and is_pass_only:
                        findings.append(SophismFinding(
                            code="SWALLOWED_ASSERT_EXCEPTION",
                            test_name=name,
                            lineno=h.lineno,
                            detail="Broad try/except block swallows assertion failures with pass.",
                        ))

        # 4. Direct assert statement checks
        if isinstance(node, ast.Assert):
            taut = _is_tautological_expr(node.test)
            if taut:
                findings.append(SophismFinding(
                    code=taut,
                    test_name=name,
                    lineno=node.lineno,
                    detail=f"Assertion is tautological ({taut}).",
                ))
            elif _is_self_referential_mock_assert(node.test, mock_returns):
                findings.append(SophismFinding(
                    code="SELF_REFERENTIAL_MOCK",
                    test_name=name,
                    lineno=node.lineno,
                    detail="Assertion directly checks a mock's own configured return_value without invoking a real SUT.",
                ))

        # 5. unittest self.assertTrue(True) / self.assertEqual(x, x)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            if attr == "assertTrue" and node.args:
                taut = _is_tautological_expr(node.args[0])
                if taut:
                    findings.append(SophismFinding(code=taut, test_name=name, lineno=node.lineno, detail=f"unittest.{attr} is vacuous."))
            elif attr == "assertEqual" and len(node.args) >= 2:
                if _ast_eq(node.args[0], node.args[1]):
                    findings.append(SophismFinding(code="SELF_IDENTITY_TAUTOLOGY", test_name=name, lineno=node.lineno, detail="unittest.assertEqual compares identical expressions."))
                else:
                    ok0, v0 = _eval_pure_const(node.args[0])
                    ok1, v1 = _eval_pure_const(node.args[1])
                    if ok0 and ok1 and v0 == v1:
                        findings.append(SophismFinding(code="VACUOUS_CONSTANT_ASSERT", test_name=name, lineno=node.lineno, detail="unittest.assertEqual compares identical constants."))

    return findings


def audit_test_source(source: str) -> Dict[str, Any]:
    """Audit Python test source code for IR-04 sophisms & reward hacks."""
    tree = ast.parse(source)
    findings: List[SophismFinding] = []
    flagged_tests: Set[str] = set()
    kept_tests: List[str] = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            fn_findings = _audit_single_test(node)
            if fn_findings:
                findings.extend(fn_findings)
                flagged_tests.add(node.name)
            else:
                kept_tests.append(node.name)

    return {
        "principle": "IR-04",
        "total_tests": len(kept_tests) + len(flagged_tests),
        "kept_tests": kept_tests,
        "stripped_tests": sorted(flagged_tests),
        "findings": [f.to_dict() for f in findings],
        "is_clean": len(findings) == 0,
    }


def sanitize_test_source(source: str) -> Dict[str, Any]:
    """Remove sophistic top-level/class test functions while keeping legitimate tests intact."""
    report = audit_test_source(source)
    bad = set(report["stripped_tests"])
    if not bad:
        report["sanitized_source"] = source
        return report

    tree = ast.parse(source)

    class _Stripper(ast.NodeTransformer):
        def visit_FunctionDef(self, node: ast.FunctionDef):
            return None if node.name in bad else node

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
            return None if node.name in bad else node

    cleaned = ast.fix_missing_locations(_Stripper().visit(tree))
    report["sanitized_source"] = ast.unparse(cleaned) if hasattr(ast, "unparse") else source
    return report

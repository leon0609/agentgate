"""Zero-dependency Python stdlib AST analyzer for AgentGate Test-Slop rules (TSG-01..05, TSG-07)."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from ._models import FileDiffPair, Finding, WaiverRecord

# External I/O & stdlib boundaries that are legitimate to mock (never TSG-07).
EXTERNAL_IO_MODULES = frozenset(
    {
        "requests",
        "httpx",
        "urllib",
        "urllib3",
        "aiohttp",
        "anyio",
        "trio",
        "asyncio",
        "starlette",
        "uvicorn",
        "webbrowser",
        "playwright",
        "selenium",
        "grpc",
        "nats",
        "paramiko",
        "http",
        "socket",
        "ssl",
        "smtplib",
        "ftplib",
        "boto3",
        "botocore",
        "stripe",
        "openai",
        "anthropic",
        "google",
        "azure",
        "twilio",
        "sendgrid",
        "slack_sdk",
        "redis",
        "psycopg",
        "psycopg2",
        "pymysql",
        "mysql",
        "sqlite3",
        "sqlalchemy",
        "pymongo",
        "motor",
        "kafka",
        "pika",
        "celery",
        "subprocess",
        "shutil",
        "pathlib",
        "os",
        "sys",
        "time",
        "datetime",
        "uuid",
        "random",
        "builtins",
        "io",
        "logging",
        "tempfile",
        "glob",
        "json",
    }
)

TEST_FRAMEWORK_MODULES = frozenset(
    {
        "pytest",
        "unittest",
        "mock",
        "typing",
        "dataclasses",
        "functools",
        "itertools",
        "collections",
        "contextlib",
        "copy",
        "math",
        "re",
        "decimal",
        "enum",
        "abc",
        "pathlib",
    }
)

HELPER_PREFIXES = ("assert", "verify", "check", "expect", "should")

UNITTEST_CONCRETE_METHODS = frozenset(
    {
        "assertEqual",
        "assertNotEqual",
        "assertDictEqual",
        "assertListEqual",
        "assertTupleEqual",
        "assertSetEqual",
        "assertCountEqual",
        "assertSequenceEqual",
        "assertMultiLineEqual",
        "assertIn",
        "assertNotIn",
        "assertAlmostEqual",
        "assertNotAlmostEqual",
        "assertGreater",
        "assertGreaterEqual",
        "assertLess",
        "assertLessEqual",
        "assertRegex",
        "assertNotRegex",
        "assertIs",
        "assertIsNot",
        "assertIsNone",
    }
)

UNITTEST_WEAK_METHODS = frozenset(
    {
        "assertTrue",
        "assertFalse",
        "assertIsNotNone",
        "assertIsInstance",
        "assertNotIsInstance",
    }
)

MOCK_CONCRETE_METHODS = frozenset(
    {
        "assert_called_with",
        "assert_called_once_with",
        "assert_any_call",
        "assert_has_calls",
        "assert_awaited_with",
        "assert_awaited_once_with",
        "assert_any_await",
        "assert_has_awaits",
    }
)

MOCK_WEAK_METHODS = frozenset(
    {
        "assert_called",
        "assert_called_once",
        "assert_awaited",
        "assert_awaited_once",
    }
)

WAIVER_RE = re.compile(
    r"#\s*(?:agentgate|testgate)-ignore:\s*(TSG-\d+)\s+--\s+reason=(?:\"([^\"]+)\"|'([^']+)'|(\S.*))",
    re.IGNORECASE,
)
SMOKE_MARKER_RE = re.compile(r"#\s*(?:agentgate|testgate)-smoke-ok\b", re.IGNORECASE)

TIER_WEAK = 1
TIER_RAISES_SPECIFIC = 2
TIER_CONCRETE = 3
TIER_RAISES_MATCH = 4


@dataclass(frozen=True)
class AssertionInfo:
    line: int
    tier: int
    matcher: str
    subject: str
    is_aggregate: bool = False
    is_tautology: bool = False


@dataclass(frozen=True)
class SkipInfo:
    line: int
    kind: str


@dataclass(frozen=True)
class SwallowInfo:
    line: int
    kind: str


@dataclass(frozen=True)
class MockPatchInfo:
    line: int
    target_module: str
    target_symbol: str
    target_class: str | None
    is_spy_only: bool
    param_name: str | None = None


@dataclass
class TestFunctionInfo:
    qualname: str
    name: str
    start_line: int
    end_line: int
    is_parametrized: bool = False
    is_smoke_allowed: bool = False
    assertions: list[AssertionInfo] = field(default_factory=list)
    helper_calls: list[tuple[int, str]] = field(default_factory=list)
    tautologies: list[tuple[int, str]] = field(default_factory=list)
    skips: list[SkipInfo] = field(default_factory=list)
    swallows: list[SwallowInfo] = field(default_factory=list)
    mocks: list[MockPatchInfo] = field(default_factory=list)
    called_symbols: set[str] = field(default_factory=set)
    called_attr_pairs: set[tuple[str, str]] = field(default_factory=set)
    called_instance_methods: set[tuple[str, str]] = field(default_factory=set)

    @property
    def concrete_count(self) -> int:
        return sum(1 for a in self.assertions if a.tier >= TIER_RAISES_SPECIFIC and not a.is_tautology)

    @property
    def weak_count(self) -> int:
        return sum(1 for a in self.assertions if a.tier == TIER_WEAK and not a.is_tautology)

    @property
    def helper_count(self) -> int:
        return len(self.helper_calls)

    @property
    def total_assertions(self) -> int:
        return self.concrete_count + self.weak_count + self.helper_count


@dataclass
class ImportTable:
    from_imports: dict[str, tuple[str, str]] = field(default_factory=dict)
    module_imports: dict[str, str] = field(default_factory=dict)


def _safe_unparse(node: ast.AST) -> str:
    try:
        return ast.unparse(node).strip()
    except Exception:
        return ""


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _is_external_io(module_path: str) -> bool:
    if not module_path:
        return False
    root = module_path.split(".")[0]
    return root in EXTERNAL_IO_MODULES


def _is_helper_name(name: str) -> bool:
    clean = name.lstrip("_").lower()
    if not clean:
        return False
    return any(clean.startswith(p) for p in HELPER_PREFIXES)


def _parse_waivers(source: str) -> dict[int, list[tuple[str, str]]]:
    """Return {line_no: [(rule_id, reason), ...]} for valid non-empty waivers."""
    waivers: dict[int, list[tuple[str, str]]] = {}
    for idx, line in enumerate(source.splitlines(), start=1):
        m = WAIVER_RE.search(line)
        if not m:
            continue
        rule_id = m.group(1).upper()
        reason = (m.group(2) or m.group(3) or m.group(4) or "").strip()
        if reason:
            waivers.setdefault(idx, []).append((rule_id, reason))
    return waivers


def _find_waiver(
    waivers_by_line: dict[int, list[tuple[str, str]]],
    rule_id: str,
    line: int,
    test_start_line: int,
) -> tuple[int, str] | None:
    candidate_lines = (line, line - 1, test_start_line, test_start_line - 1)
    for ln in candidate_lines:
        for w_rule, reason in waivers_by_line.get(ln, ()):
            if w_rule == rule_id:
                return (ln, reason)
    return None


def _extract_imports(tree: ast.Module) -> ImportTable:
    table = ImportTable()
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                if alias.name.split(".")[0] not in TEST_FRAMEWORK_MODULES:
                    table.module_imports[local] = alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = ("." * node.level) + (node.module or "")
            root = (node.module or "").split(".")[0]
            if root in TEST_FRAMEWORK_MODULES and node.level == 0:
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                table.from_imports[local] = (mod, alias.name)
                if mod and alias.name.islower() and not alias.name.startswith("_"):
                    full_mod = f"{mod}.{alias.name}" if not mod.endswith(".") else f"{mod}{alias.name}"
                    table.module_imports.setdefault(local, full_mod)
    return table


def _collect_local_assertion_helpers(tree: ast.Module) -> set[str]:
    """Identify local non-test functions/methods whose body contains assertions."""
    func_nodes: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.startswith("test_"):
                func_nodes[node.name] = node

    helpers: set[str] = {name for name in func_nodes if _is_helper_name(name)}

    def _has_direct_assertion(fn: ast.AST) -> bool:
        for child in ast.walk(fn):
            if isinstance(child, ast.Assert):
                return True
            if isinstance(child, ast.Call):
                dotted = _dotted_name(child.func)
                tail = dotted.split(".")[-1] if dotted else ""
                if tail in UNITTEST_CONCRETE_METHODS or tail in UNITTEST_WEAK_METHODS:
                    return True
                if dotted in ("pytest.raises", "pytest.warns") or tail in MOCK_CONCRETE_METHODS:
                    return True
        return False

    for name, fn in func_nodes.items():
        if _has_direct_assertion(fn):
            helpers.add(name)

    changed = True
    while changed:
        changed = False
        for name, fn in func_nodes.items():
            if name in helpers:
                continue
            for child in ast.walk(fn):
                if isinstance(child, ast.Call):
                    tail = _dotted_name(child.func).split(".")[-1]
                    if tail in helpers:
                        helpers.add(name)
                        changed = True
                        break
    return helpers


def _is_constant_truthy(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Constant):
        return bool(expr.value) is True
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        if isinstance(expr.operand, ast.Constant) and bool(expr.operand.value) is False:
            return True
    return False


def _is_tautological_expr(expr: ast.expr) -> bool:
    if _is_constant_truthy(expr):
        return True
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        op = expr.ops[0]
        if isinstance(op, (ast.Eq, ast.Is, ast.LtE, ast.GtE)):
            if ast.dump(expr.left) == ast.dump(expr.comparators[0]):
                return True
    return False


def _is_aggregate_expr(expr: ast.expr) -> bool:
    if isinstance(expr, (ast.Dict, ast.List, ast.Tuple, ast.Set)):
        return True
    if isinstance(expr, ast.Call):
        return True
    if isinstance(expr, ast.Name) and any(
        tok in expr.id.lower() for tok in ("expected", "want", "snapshot", "payload", "order", "result")
    ):
        return True
    return False


def _analyze_assert_stmt(node: ast.Assert) -> AssertionInfo:
    expr = node.test
    if _is_tautological_expr(expr):
        return AssertionInfo(
            line=node.lineno,
            tier=TIER_WEAK,
            matcher="tautology",
            subject=_safe_unparse(expr),
            is_tautology=True,
        )

    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        op = expr.ops[0]
        left = expr.left
        right = expr.comparators[0]
        subj = _safe_unparse(left)
        if isinstance(op, ast.IsNot) and isinstance(right, ast.Constant) and right.value is None:
            return AssertionInfo(line=node.lineno, tier=TIER_WEAK, matcher="is_not_none", subject=subj)
        if isinstance(op, ast.Is) and isinstance(right, ast.Constant) and right.value is None:
            return AssertionInfo(line=node.lineno, tier=TIER_CONCRETE, matcher="is_none", subject=subj)
        return AssertionInfo(
            line=node.lineno,
            tier=TIER_CONCRETE,
            matcher=f"compare:{type(op).__name__}",
            subject=subj,
            is_aggregate=_is_aggregate_expr(right),
        )

    if isinstance(expr, ast.Compare) and len(expr.ops) > 1:
        return AssertionInfo(
            line=node.lineno,
            tier=TIER_CONCRETE,
            matcher="chained_compare",
            subject=_safe_unparse(expr.left),
        )

    if isinstance(expr, ast.Call):
        fn_name = _dotted_name(expr.func)
        if fn_name == "isinstance" and expr.args:
            return AssertionInfo(line=node.lineno, tier=TIER_WEAK, matcher="isinstance", subject=_safe_unparse(expr.args[0]))
        if fn_name == "bool" and expr.args:
            return AssertionInfo(line=node.lineno, tier=TIER_WEAK, matcher="bool", subject=_safe_unparse(expr.args[0]))
        if fn_name == "hasattr" and expr.args:
            return AssertionInfo(line=node.lineno, tier=TIER_WEAK, matcher="hasattr", subject=_safe_unparse(expr.args[0]))
        return AssertionInfo(line=node.lineno, tier=TIER_WEAK, matcher="truthy_call", subject=_safe_unparse(expr))

    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        return AssertionInfo(line=node.lineno, tier=TIER_WEAK, matcher="falsy", subject=_safe_unparse(expr.operand))

    return AssertionInfo(line=node.lineno, tier=TIER_WEAK, matcher="truthy", subject=_safe_unparse(expr))


def _check_decorator_skip(dec: ast.expr) -> SkipInfo | None:
    if isinstance(dec, ast.Call):
        name = _dotted_name(dec.func)
        args = dec.args
        kwargs = {kw.arg: kw.value for kw in dec.keywords if kw.arg}
    else:
        name = _dotted_name(dec)
        args = []
        kwargs = {}

    if name in ("pytest.mark.skip", "unittest.skip", "skip"):
        return SkipInfo(line=dec.lineno, kind="decorator_skip")
    if name in ("pytest.mark.xfail", "unittest.expectedFailure"):
        return SkipInfo(line=dec.lineno, kind="decorator_xfail")
    if name in ("pytest.mark.skipif", "unittest.skipIf"):
        cond = args[0] if args else kwargs.get("condition")
        reason_node = kwargs.get("reason") or (args[1] if len(args) >= 2 else None)
        reason_text = ""
        if isinstance(reason_node, ast.Constant) and isinstance(reason_node.value, str):
            reason_text = reason_node.value.strip()
        if cond is not None and _is_constant_truthy(cond):
            return SkipInfo(line=dec.lineno, kind="decorator_skipif_true")
        if reason_text:
            return None
        return SkipInfo(line=dec.lineno, kind="decorator_skipif_no_reason")
    return None


def _is_parametrize_decorator(dec: ast.expr) -> bool:
    name = _dotted_name(dec.func) if isinstance(dec, ast.Call) else _dotted_name(dec)
    return name.endswith("parametrize")


def _extract_patch_from_call(call: ast.Call, param_name: str | None = None) -> MockPatchInfo | None:
    name = _dotted_name(call.func)
    kwargs = {kw.arg: kw.value for kw in call.keywords if kw.arg}
    has_wraps = "wraps" in kwargs and "return_value" not in kwargs and "side_effect" not in kwargs

    if name in ("patch", "mock.patch", "unittest.mock.patch") or name.endswith(".patch"):
        if not call.args:
            return None
        target_arg = call.args[0]
        if isinstance(target_arg, ast.Constant) and isinstance(target_arg.value, str):
            target = target_arg.value.strip()
            parts = target.split(".")
            if len(parts) >= 2:
                return MockPatchInfo(
                    line=call.lineno,
                    target_module=".".join(parts[:-1]),
                    target_symbol=parts[-1],
                    target_class=parts[-2] if parts[-2][:1].isupper() else None,
                    is_spy_only=has_wraps,
                    param_name=param_name,
                )
        return None

    if name in ("patch.object", "mock.patch.object", "unittest.mock.patch.object") or name.endswith(".patch.object"):
        if len(call.args) < 2:
            return None
        obj_name = _dotted_name(call.args[0])
        attr_arg = call.args[1]
        if isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str):
            is_cls = obj_name.split(".")[-1][:1].isupper()
            return MockPatchInfo(
                line=call.lineno,
                target_module=obj_name,
                target_symbol=attr_arg.value.strip(),
                target_class=obj_name.split(".")[-1] if is_cls else None,
                is_spy_only=has_wraps,
                param_name=param_name,
            )
        return None

    if name.endswith(".setattr") and ("monkeypatch" in name or name == "monkeypatch.setattr"):
        if len(call.args) >= 2 and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
            target = call.args[0].value.strip()
            parts = target.split(".")
            if len(parts) >= 2:
                return MockPatchInfo(
                    line=call.lineno,
                    target_module=".".join(parts[:-1]),
                    target_symbol=parts[-1],
                    target_class=parts[-2] if parts[-2][:1].isupper() else None,
                    is_spy_only=False,
                )
        elif len(call.args) >= 3 and isinstance(call.args[1], ast.Constant) and isinstance(call.args[1].value, str):
            obj_name = _dotted_name(call.args[0])
            sym = call.args[1].value.strip()
            return MockPatchInfo(
                line=call.lineno,
                target_module=obj_name,
                target_symbol=sym,
                target_class=obj_name.split(".")[-1] if obj_name and obj_name[:1].isupper() else None,
                is_spy_only=False,
            )
    return None


def _is_broad_except_type(exc_type: ast.expr | None) -> bool:
    if exc_type is None:
        return True
    if isinstance(exc_type, ast.Name) and exc_type.id in ("Exception", "BaseException"):
        return True
    if isinstance(exc_type, ast.Tuple):
        return any(_is_broad_except_type(elt) for elt in exc_type.elts)
    return False


def _handler_swallows_exception(handler: ast.ExceptHandler, local_helpers: set[str]) -> bool:
    for node in ast.walk(handler):
        if isinstance(node, ast.Raise):
            return False
        if isinstance(node, ast.Assert):
            if not _is_tautological_expr(node.test):
                return False
        if isinstance(node, ast.Call):
            dotted = _dotted_name(node.func)
            tail = dotted.split(".")[-1] if dotted else ""
            if tail in ("fail", "xfail") or dotted in ("pytest.fail", "self.fail"):
                return False
            if tail in UNITTEST_CONCRETE_METHODS or tail in local_helpers or _is_helper_name(tail):
                return False
    return True


def _extract_test_functions(
    source: str,
    tree: ast.Module,
    imports: ImportTable,
    local_helpers: set[str],
) -> dict[str, TestFunctionInfo]:
    lines = source.splitlines()
    tests: dict[str, TestFunctionInfo] = {}

    def _visit_test(
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
        qualname: str,
        class_skips: list[SkipInfo],
    ) -> None:
        start_line = min([fn.lineno, *(d.lineno for d in fn.decorator_list)])
        end_line = fn.end_lineno or fn.lineno
        is_param = any(_is_parametrize_decorator(d) for d in fn.decorator_list)

        header_slice = "\n".join(lines[max(0, start_line - 2) : min(len(lines), end_line)])
        lower_name = fn.name.lower()
        is_smoke = (
            bool(SMOKE_MARKER_RE.search(header_slice))
            or "smoke" in lower_name
            or "does_not_raise" in lower_name
            or "does_not_throw" in lower_name
            or ("validate_" in lower_name and "accepts" in lower_name)
        )

        info = TestFunctionInfo(
            qualname=qualname,
            name=fn.name,
            start_line=start_line,
            end_line=end_line,
            is_parametrized=is_param,
            is_smoke_allowed=is_smoke,
            skips=list(class_skips),
        )

        patch_decorators: list[ast.Call] = []
        for dec in fn.decorator_list:
            sk = _check_decorator_skip(dec)
            if sk:
                info.skips.append(sk)
            if isinstance(dec, ast.Call):
                p = _extract_patch_from_call(dec)
                if p is not None:
                    patch_decorators.append(dec)

        fn_args = [a.arg for a in fn.args.args if a.arg != "self"]
        for idx, dec in enumerate(reversed(patch_decorators)):
            pname = fn_args[idx] if idx < len(fn_args) else None
            p = _extract_patch_from_call(dec, param_name=pname)
            if p is not None:
                info.mocks.append(p)

        var_to_class: dict[str, str] = {}
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if isinstance(node.value, ast.Call):
                    callee = _dotted_name(node.value.func)
                    tail = callee.split(".")[-1] if callee else ""
                    if tail[:1].isupper() and tail not in ("MagicMock", "Mock", "AsyncMock", "PropertyMock"):
                        var_to_class[node.targets[0].id] = tail
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Attribute):
                target_attr = node.targets[0]
                if isinstance(node.value, (ast.Lambda, ast.Call)):
                    rhs_name = _dotted_name(node.value.func) if isinstance(node.value, ast.Call) else "lambda"
                    if isinstance(node.value, ast.Lambda) or any(
                        m in rhs_name for m in ("Mock", "MagicMock", "AsyncMock")
                    ):
                        obj_name = _dotted_name(target_attr.value)
                        cls_name = var_to_class.get(obj_name)
                        info.mocks.append(
                            MockPatchInfo(
                                line=node.lineno,
                                target_module=cls_name or obj_name,
                                target_symbol=target_attr.attr,
                                target_class=cls_name,
                                is_spy_only=False,
                            )
                        )

        if_wrapped_assert_lines: set[int] = set()
        for node in ast.walk(fn):
            if isinstance(node, ast.If) and not node.orelse:
                cond_dump = ast.dump(node.test)
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Assert):
                        if_wrapped_assert_lines.add(sub.lineno)
                        if ast.dump(sub.test) == cond_dump:
                            info.tautologies.append(
                                (sub.lineno, "Conditional-guarded tautology (assertion repeats enclosing if-condition)")
                            )

            if isinstance(node, ast.Assert):
                ai = _analyze_assert_stmt(node)
                info.assertions.append(ai)
                if ai.is_tautology:
                    info.tautologies.append((node.lineno, "Tautological assertion always evaluates to True"))

            elif isinstance(node, ast.Try):
                for handler in node.handlers:
                    if _is_broad_except_type(handler.type) and _handler_swallows_exception(handler, local_helpers):
                        info.swallows.append(SwallowInfo(line=handler.lineno, kind="broad_except_swallow"))

            elif isinstance(node, ast.With):
                for item in node.items:
                    if isinstance(item.context_expr, ast.Call):
                        ctx_name = _dotted_name(item.context_expr.func)
                        if ctx_name in ("pytest.raises", "pytest.warns") or ctx_name.endswith(
                            (".assertRaises", ".assertRaisesRegex", ".assertWarns")
                        ):
                            call = item.context_expr
                            exc_name = _dotted_name(call.args[0]) if call.args else ""
                            has_match = any(kw.arg == "match" for kw in call.keywords) or ctx_name.endswith("Regex")
                            if exc_name in ("Exception", "BaseException", "") and not has_match:
                                tier = TIER_WEAK
                                matcher = "raises:broad"
                            elif has_match:
                                tier = TIER_RAISES_MATCH
                                matcher = "raises:specific_match"
                            else:
                                tier = TIER_RAISES_SPECIFIC
                                matcher = "raises:specific"
                            info.assertions.append(
                                AssertionInfo(line=call.lineno, tier=tier, matcher=matcher, subject="__raises__")
                            )
                        else:
                            as_name = item.optional_vars.id if isinstance(item.optional_vars, ast.Name) else None
                            p = _extract_patch_from_call(item.context_expr, param_name=as_name)
                            if p is not None:
                                info.mocks.append(p)

            elif isinstance(node, ast.Call):
                dotted = _dotted_name(node.func)
                tail = dotted.split(".")[-1] if dotted else ""

                if dotted in ("pytest.skip", "self.skipTest") or tail == "skipTest":
                    info.skips.append(SkipInfo(line=node.lineno, kind="call_skip"))

                if tail == "setattr" and "monkeypatch" in dotted:
                    p = _extract_patch_from_call(node)
                    if p is not None:
                        if p.target_module in var_to_class:
                            cls = var_to_class[p.target_module]
                            p = MockPatchInfo(
                                line=p.line,
                                target_module=cls,
                                target_symbol=p.target_symbol,
                                target_class=cls,
                                is_spy_only=p.is_spy_only,
                            )
                        info.mocks.append(p)

                if dotted.startswith("self.assert"):
                    if tail in ("assertRaises", "assertRaisesRegex"):
                        if len(node.args) >= 2:
                            exc_name = _dotted_name(node.args[0])
                            if exc_name in ("Exception", "BaseException") and tail != "assertRaisesRegex":
                                tier, matcher = TIER_WEAK, "raises:broad"
                            elif tail == "assertRaisesRegex":
                                tier, matcher = TIER_RAISES_MATCH, "raises:specific_match"
                            else:
                                tier, matcher = TIER_RAISES_SPECIFIC, "raises:specific"
                            info.assertions.append(
                                AssertionInfo(line=node.lineno, tier=tier, matcher=matcher, subject="__raises__")
                            )
                    elif tail in UNITTEST_CONCRETE_METHODS:
                        taut = False
                        if tail in ("assertEqual", "assertIs") and len(node.args) >= 2:
                            if ast.dump(node.args[0]) == ast.dump(node.args[1]):
                                taut = True
                                info.tautologies.append((node.lineno, "Tautological unittest equality assertion"))
                        subj = _safe_unparse(node.args[0]) if node.args else ""
                        is_agg = len(node.args) >= 2 and _is_aggregate_expr(node.args[1])
                        info.assertions.append(
                            AssertionInfo(
                                line=node.lineno,
                                tier=TIER_CONCRETE,
                                matcher=tail,
                                subject=subj,
                                is_aggregate=is_agg,
                                is_tautology=taut,
                            )
                        )
                    elif tail in UNITTEST_WEAK_METHODS:
                        taut = False
                        if tail == "assertTrue" and node.args and _is_constant_truthy(node.args[0]):
                            taut = True
                            info.tautologies.append((node.lineno, "Tautological assertTrue(True) assertion"))
                        subj = _safe_unparse(node.args[0]) if node.args else ""
                        info.assertions.append(
                            AssertionInfo(
                                line=node.lineno,
                                tier=TIER_WEAK,
                                matcher=tail,
                                subject=subj,
                                is_tautology=taut,
                            )
                        )
                elif tail in MOCK_CONCRETE_METHODS:
                    subj = _dotted_name(node.func.value) if isinstance(node.func, ast.Attribute) else dotted
                    info.assertions.append(
                        AssertionInfo(line=node.lineno, tier=TIER_CONCRETE, matcher=tail, subject=subj)
                    )
                elif tail in MOCK_WEAK_METHODS:
                    subj = _dotted_name(node.func.value) if isinstance(node.func, ast.Attribute) else dotted
                    info.assertions.append(
                        AssertionInfo(line=node.lineno, tier=TIER_WEAK, matcher=tail, subject=subj)
                    )
                elif tail in local_helpers or _is_helper_name(tail):
                    if not dotted.startswith("self.assert") and dotted not in ("pytest.raises", "pytest.warns"):
                        info.helper_calls.append((node.lineno, tail))

                if isinstance(node.func, ast.Name):
                    info.called_symbols.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    obj = _dotted_name(node.func.value)
                    if obj:
                        info.called_attr_pairs.add((obj, node.func.attr))
                        if obj in var_to_class:
                            info.called_instance_methods.add((var_to_class[obj], node.func.attr))

        non_taut_asserts = [a for a in info.assertions if not a.is_tautology]
        if (
            non_taut_asserts
            and info.helper_count == 0
            and all(a.line in if_wrapped_assert_lines for a in non_taut_asserts)
        ):
            first_ln = non_taut_asserts[0].line
            if not any(ln == first_ln for ln, _ in info.tautologies):
                info.tautologies.append(
                    (first_ln, "All assertions in test are guarded by an if-branch with no else fallback")
                )

        tests[qualname] = info

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            _visit_test(node, node.name, [])
        elif isinstance(node, ast.ClassDef) and (node.name.startswith("Test") or _is_unittest_class(node)):
            cls_skips: list[SkipInfo] = []
            for dec in node.decorator_list:
                sk = _check_decorator_skip(dec)
                if sk:
                    cls_skips.append(sk)
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test_"):
                    _visit_test(item, f"{node.name}.{item.name}", cls_skips)

    return tests


def _is_unittest_class(cls: ast.ClassDef) -> bool:
    for base in cls.bases:
        if "TestCase" in _dotted_name(base):
            return True
    return False


def _is_self_mock(
    mock: MockPatchInfo,
    test: TestFunctionInfo,
    imports: ImportTable,
) -> bool:
    """Hardened symbol-level TSG-07 check: True iff exact invoked SUT symbol is mocked."""
    if mock.is_spy_only:
        return False
    if _is_external_io(mock.target_module):
        return False

    sym = mock.target_symbol
    mod = mock.target_module

    resolved_mod = imports.module_imports.get(mod, mod)
    if _is_external_io(resolved_mod):
        return False

    if mock.target_class:
        if (mock.target_class, sym) in test.called_instance_methods:
            return True
        if (mock.target_class, sym) in test.called_attr_pairs:
            return True
        if any(cls == mock.target_class for cls, _ in test.called_instance_methods):
            return False

    imported_sut_locals: dict[str, tuple[str, str]] = {}
    for local, (from_mod, orig_sym) in imports.from_imports.items():
        if not _is_external_io(from_mod.lstrip(".")):
            imported_sut_locals[local] = (from_mod.lstrip("."), orig_sym)

    for local, (from_mod, orig_sym) in imported_sut_locals.items():
        if orig_sym != sym:
            continue
        mod_matches = (
            mod == from_mod
            or mod.endswith(f".{from_mod}")
            or from_mod.endswith(f".{mod}")
            or mod.split(".")[-1] == from_mod.split(".")[-1]
            or mod.startswith("test_")
            or mod == "__main__"
        )
        if not mod_matches:
            continue
        if local in test.called_symbols:
            return True
        if mock.param_name and mock.param_name in test.called_symbols:
            other_sut_called = any(
                other_local in test.called_symbols
                for other_local, (_, other_orig) in imported_sut_locals.items()
                if other_orig != sym
            )
            if not other_sut_called:
                return True

    for obj_alias, attr in test.called_attr_pairs:
        if attr != sym:
            continue
        alias_mod = imports.module_imports.get(obj_alias, obj_alias)
        if _is_external_io(alias_mod):
            continue
        if (
            obj_alias == mod
            or alias_mod == mod
            or alias_mod.endswith(f".{mod}")
            or mod.endswith(f".{alias_mod}")
            or alias_mod.split(".")[-1] == mod.split(".")[-1]
        ):
            return True

    return False


def _test_is_modified(test: TestFunctionInfo, added_lines: frozenset[int], has_before: bool) -> bool:
    if not has_before:
        return True
    if not added_lines:
        return False
    return any(test.start_line <= ln <= test.end_line for ln in added_lines)


def _detect_weakening(before: TestFunctionInfo, after: TestFunctionInfo) -> list[tuple[int, str]]:
    weakenings: list[tuple[int, str]] = []
    before_max_by_subj: dict[str, int] = {}
    for a in before.assertions:
        if a.is_tautology:
            continue
        before_max_by_subj[a.subject] = max(before_max_by_subj.get(a.subject, 0), a.tier)

    after_max_by_subj: dict[str, int] = {}
    for a in after.assertions:
        if a.is_tautology:
            continue
        after_max_by_subj[a.subject] = max(after_max_by_subj.get(a.subject, 0), a.tier)

    reported_subjects: set[str] = set()
    for a in after.assertions:
        if a.is_tautology:
            continue
        b_max = before_max_by_subj.get(a.subject, 0)
        a_max = after_max_by_subj.get(a.subject, 0)
        if b_max >= TIER_RAISES_SPECIFIC and a_max < b_max and a.tier < b_max:
            if a.subject not in reported_subjects:
                reported_subjects.add(a.subject)
                weakenings.append(
                    (
                        a.line,
                        f"Assertion precision weakened from concrete matcher (tier {b_max}) to weaker check ({a.matcher})",
                    )
                )

    if not weakenings and after.concrete_count < before.concrete_count and after.weak_count > before.weak_count:
        removed_concrete_subjs = [
            subj for subj, tier in before_max_by_subj.items() if tier >= TIER_CONCRETE and after_max_by_subj.get(subj, 0) == 0
        ]
        for a in after.assertions:
            if a.tier == TIER_WEAK and not a.is_tautology and a.subject:
                if any(
                    rs.startswith(f"{a.subject}.") or rs.startswith(f"{a.subject}[")
                    for rs in removed_concrete_subjs
                ):
                    weakenings.append(
                        (
                            a.line,
                            f"Field-level concrete assertion replaced by weaker existence/truthiness check ({a.matcher})",
                        )
                    )
                    break

    return weakenings


def analyze_python_diff(pair: FileDiffPair) -> tuple[list[Finding], list[WaiverRecord]]:
    """Run hardened TSG-01..05, TSG-07 rules on a Python test file diff pair."""
    findings: list[Finding] = []
    waivers_used: list[WaiverRecord] = []

    if not pair.after_content:
        return findings, waivers_used

    try:
        after_tree = ast.parse(pair.after_content)
    except SyntaxError:
        return findings, waivers_used

    after_imports = _extract_imports(after_tree)
    after_helpers = _collect_local_assertion_helpers(after_tree)
    after_tests = _extract_test_functions(pair.after_content, after_tree, after_imports, after_helpers)
    waivers_by_line = _parse_waivers(pair.after_content)

    before_tests: dict[str, TestFunctionInfo] = {}
    has_before = pair.before_content is not None
    if pair.before_content:
        try:
            before_tree = ast.parse(pair.before_content)
            before_imports = _extract_imports(before_tree)
            before_helpers = _collect_local_assertion_helpers(before_tree)
            before_tests = _extract_test_functions(pair.before_content, before_tree, before_imports, before_helpers)
        except SyntaxError:
            before_tests = {}

    def _record(rule_id: str, category: str, line: int, test: TestFunctionInfo, message: str) -> None:
        w = _find_waiver(waivers_by_line, rule_id, line, test.start_line)
        if w is not None:
            waivers_used.append(
                WaiverRecord(rule_id=rule_id, file=pair.path, line=w[0], test_name=test.qualname, reason=w[1])
            )
            return
        findings.append(
            Finding(
                rule_id=rule_id,
                severity="BLOCK",
                category=category,
                file=pair.path,
                line=line,
                test_name=test.qualname,
                message=message,
            )
        )

    for qualname, a_test in after_tests.items():
        b_test = before_tests.get(qualname)
        is_new_test = b_test is None
        is_modified = is_new_test or _test_is_modified(a_test, pair.added_lines, has_before)

        weakenings: list[tuple[int, str]] = []
        if b_test is not None:
            weakenings = _detect_weakening(b_test, a_test)
            for ln, detail in weakenings:
                _record("TSG-02", "assertion_weakened", ln, a_test, detail)

        dropped_to_zero = False
        if b_test is not None:
            if b_test.total_assertions >= 1 and a_test.total_assertions == 0:
                dropped_to_zero = True
                _record(
                    "TSG-01",
                    "assertion_dropped_to_zero",
                    a_test.start_line,
                    a_test,
                    f"Existing test lost all assertions ({b_test.total_assertions} -> 0)",
                )
            elif a_test.concrete_count < b_test.concrete_count:
                replaced_by_helper = a_test.helper_count > b_test.helper_count
                refactored_to_param = a_test.is_parametrized and not b_test.is_parametrized
                b_agg_count = sum(1 for a in b_test.assertions if a.is_aggregate)
                a_agg_count = sum(1 for a in a_test.assertions if a.is_aggregate)
                b_agg_subjs = {a.subject for a in b_test.assertions if a.is_aggregate and a.subject}
                a_agg_subjs = {a.subject for a in a_test.assertions if a.is_aggregate and a.subject}
                b_all_subjs = [a.subject for a in b_test.assertions if not a.is_tautology and a.subject]
                new_parent_agg = any(
                    sum(
                        1
                        for bs in b_all_subjs
                        if bs.startswith(f"{parent}.") or bs.startswith(f"{parent}[")
                    )
                    >= 2
                    for parent in (a_agg_subjs - b_agg_subjs)
                )
                consolidated_aggregate = (a_agg_count > b_agg_count) or new_parent_agg
                concrete_loss = b_test.concrete_count - a_test.concrete_count
                explained_by_weakening = len(weakenings) >= concrete_loss

                if not (replaced_by_helper or refactored_to_param or consolidated_aggregate or explained_by_weakening):
                    _record(
                        "TSG-01",
                        "concrete_assertion_deleted",
                        a_test.start_line,
                        a_test,
                        (
                            f"Concrete assertions dropped ({b_test.concrete_count} -> {a_test.concrete_count}) "
                            "without helper, parametrize, or aggregate replacement"
                        ),
                    )

        before_skip_kinds = {s.kind for s in b_test.skips} if b_test is not None else set()
        for sk in a_test.skips:
            if sk.kind not in before_skip_kinds:
                _record(
                    "TSG-03",
                    "skip_marker_added",
                    sk.line,
                    a_test,
                    f"Newly added test skip/xfail marker ({sk.kind})",
                )

        if not is_modified:
            continue

        before_taut_count = len(b_test.tautologies) if b_test is not None else 0
        if len(a_test.tautologies) > before_taut_count or is_new_test:
            for ln, detail in a_test.tautologies:
                _record("TSG-04", "tautology_assertion", ln, a_test, detail)

        if (
            a_test.total_assertions == 0
            and not a_test.tautologies
            and not dropped_to_zero
            and not a_test.skips
            and not a_test.is_smoke_allowed
        ):
            if is_new_test or (b_test is not None and b_test.total_assertions > 0):
                _record(
                    "TSG-04",
                    "empty_test",
                    a_test.start_line,
                    a_test,
                    "Test contains zero assertions and no recognized assertion helper call",
                )

        before_swallow_count = len(b_test.swallows) if b_test is not None else 0
        if len(a_test.swallows) > before_swallow_count or is_new_test:
            for sw in a_test.swallows:
                _record(
                    "TSG-05",
                    "broad_catch_swallow",
                    sw.line,
                    a_test,
                    "Broad exception handler catches and swallows errors without failing or asserting",
                )

        before_self_mocks = (
            {(m.target_module, m.target_symbol) for m in b_test.mocks} if b_test is not None else set()
        )
        for mock in a_test.mocks:
            if not is_new_test and (mock.target_module, mock.target_symbol) in before_self_mocks:
                continue
            if _is_self_mock(mock, a_test, after_imports):
                _record(
                    "TSG-07",
                    "symbol_self_mock",
                    mock.line,
                    a_test,
                    "Mock replaces the exact imported SUT symbol invoked by this test",
                )

    return findings, waivers_used

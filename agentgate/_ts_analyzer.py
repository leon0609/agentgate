"""Zero-dependency TypeScript/JavaScript lexer & structural analyzer (TSG-01..05, TSG-07)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ._models import FileDiffPair, Finding, WaiverRecord

EXTERNAL_IO_PACKAGES = frozenset(
    {
        "axios",
        "got",
        "undici",
        "node-fetch",
        "superagent",
        "fetch",
        "ky",
        "prisma",
        "@prisma/client",
        "typeorm",
        "sequelize",
        "mongoose",
        "knex",
        "drizzle-orm",
        "redis",
        "ioredis",
        "pg",
        "mysql2",
        "mongodb",
        "kafkajs",
        "bullmq",
        "amqplib",
        "stripe",
        "openai",
        "@anthropic-ai/sdk",
        "aws-sdk",
        "fs",
        "node:fs",
        "fs/promises",
        "node:fs/promises",
        "path",
        "node:path",
        "child_process",
        "node:child_process",
        "http",
        "node:http",
        "https",
        "node:https",
        "net",
        "node:net",
        "dns",
        "node:dns",
        "crypto",
        "node:crypto",
        "os",
        "node:os",
        "nodemailer",
        "twilio",
    }
)

EXTERNAL_IO_PREFIXES = ("@aws-sdk/", "@google-cloud/", "@azure/", "@sendgrid/", "node:")

HELPER_PREFIXES = ("assert", "verify", "check", "expect", "should")

CONCRETE_MATCHERS = frozenset(
    {
        "toBe",
        "toEqual",
        "toStrictEqual",
        "toMatchObject",
        "toContain",
        "toContainEqual",
        "toHaveLength",
        "toMatch",
        "toMatchSnapshot",
        "toMatchInlineSnapshot",
        "toThrowErrorMatchingSnapshot",
        "toBeCloseTo",
        "toBeGreaterThan",
        "toBeGreaterThanOrEqual",
        "toBeLessThan",
        "toBeLessThanOrEqual",
        "toHaveProperty",
        "toHaveBeenCalledWith",
        "toHaveBeenCalledTimes",
        "toHaveBeenLastCalledWith",
        "toHaveBeenNthCalledWith",
        "toHaveReturnedWith",
        "toBeNull",
        "toBeUndefined",
        "toBeNaN",
        "strictEqual",
        "deepStrictEqual",
        "deepEqual",
        "equal",
        "notStrictEqual",
        "notEqual",
        "match",
        "rejects",
    }
)

WEAK_MATCHERS = frozenset(
    {
        "toBeTruthy",
        "toBeFalsy",
        "toBeDefined",
        "toBeInstanceOf",
        "toHaveBeenCalled",
        "toHaveReturned",
        "ok",
    }
)

WAIVER_RE = re.compile(
    r"//\s*(?:agentgate|testgate)-ignore:\s*(TSG-\d+)\s+--\s+reason=(?:\"([^\"]+)\"|'([^']+)'|(\S.*))",
    re.IGNORECASE,
)
SMOKE_MARKER_RE = re.compile(r"//\s*(?:agentgate|testgate)-smoke-ok\b", re.IGNORECASE)

TIER_WEAK = 1
TIER_CONCRETE = 3


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    line: int


@dataclass(frozen=True)
class TSAssertionInfo:
    line: int
    tier: int
    matcher: str
    subject: str
    is_aggregate: bool = False
    is_tautology: bool = False


@dataclass(frozen=True)
class TSSkipInfo:
    line: int
    kind: str


@dataclass(frozen=True)
class TSMockInfo:
    line: int
    kind: str
    module_path: str
    symbol: str | None
    uses_import_original: bool = False
    overridden_symbols: frozenset[str] = field(default_factory=frozenset)


@dataclass
class TSImportInfo:
    named_imports: dict[str, tuple[str, str]] = field(default_factory=dict)
    namespace_imports: dict[str, str] = field(default_factory=dict)


@dataclass
class TSTestBlock:
    qualname: str
    name: str
    start_line: int
    end_line: int
    is_parametrized: bool = False
    is_smoke_allowed: bool = False
    assertions: list[TSAssertionInfo] = field(default_factory=list)
    helper_calls: list[tuple[int, str]] = field(default_factory=list)
    tautologies: list[tuple[int, str]] = field(default_factory=list)
    skips: list[TSSkipInfo] = field(default_factory=list)
    swallows: list[tuple[int, str]] = field(default_factory=list)
    mocks: list[TSMockInfo] = field(default_factory=list)
    called_symbols: set[str] = field(default_factory=set)
    called_member_pairs: set[tuple[str, str]] = field(default_factory=set)
    var_to_class: dict[str, str] = field(default_factory=dict)

    @property
    def concrete_count(self) -> int:
        return sum(1 for a in self.assertions if a.tier >= TIER_CONCRETE and not a.is_tautology)

    @property
    def weak_count(self) -> int:
        return sum(1 for a in self.assertions if a.tier == TIER_WEAK and not a.is_tautology)

    @property
    def helper_count(self) -> int:
        return len(self.helper_calls)

    @property
    def total_assertions(self) -> int:
        return self.concrete_count + self.weak_count + self.helper_count


_REGEX_PREV_KEYWORDS = frozenset(
    {"return", "case", "throw", "in", "of", "typeof", "void", "delete", "new", "await", "yield", "else"}
)
_REGEX_PREV_PUNCT = frozenset({"(", "[", "{", ",", ";", ":", "=", "!", "&", "|", "?", "+", "-", "*", "%", "<", ">"})


def tokenize_ts(source: str) -> list[Token]:
    tokens: list[Token] = []
    n = len(source)
    i = 0
    line = 1

    while i < n:
        ch = source[i]

        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in " \t\r":
            i += 1
            continue

        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    line += 1
                i += 1
            i = min(n, i + 2)
            continue

        if ch in ("'", '"'):
            quote = ch
            start_line = line
            buf = [ch]
            i += 1
            while i < n:
                c = source[i]
                buf.append(c)
                if c == "\n":
                    line += 1
                if c == "\\" and i + 1 < n:
                    i += 1
                    buf.append(source[i])
                    if source[i] == "\n":
                        line += 1
                elif c == quote:
                    i += 1
                    break
                i += 1
            tokens.append(Token("STRING", "".join(buf), start_line))
            continue

        if ch == "`":
            start_line = line
            buf = [ch]
            i += 1
            depth = 0
            while i < n:
                c = source[i]
                buf.append(c)
                if c == "\n":
                    line += 1
                if c == "\\" and i + 1 < n:
                    i += 1
                    buf.append(source[i])
                    if source[i] == "\n":
                        line += 1
                elif c == "$" and i + 1 < n and source[i + 1] == "{":
                    depth += 1
                    i += 1
                    buf.append("{")
                elif c == "}" and depth > 0:
                    depth -= 1
                elif c == "`" and depth == 0:
                    i += 1
                    break
                i += 1
            tokens.append(Token("STRING", "".join(buf), start_line))
            continue

        if ch == "/":
            prev = tokens[-1] if tokens else None
            can_be_regex = (
                prev is None
                or (prev.kind == "IDENT" and prev.value in _REGEX_PREV_KEYWORDS)
                or (prev.kind in ("PUNCT", "OP") and prev.value[-1:] in _REGEX_PREV_PUNCT)
            )
            if can_be_regex:
                start_line = line
                j = i + 1
                in_class = False
                found_end = False
                while j < n and source[j] != "\n":
                    c = source[j]
                    if c == "\\":
                        j += 2
                        continue
                    if c == "[":
                        in_class = True
                    elif c == "]":
                        in_class = False
                    elif c == "/" and not in_class:
                        j += 1
                        while j < n and source[j].isalpha():
                            j += 1
                        found_end = True
                        break
                    j += 1
                if found_end:
                    tokens.append(Token("STRING", source[i:j], start_line))
                    i = j
                    continue

        if ch.isalpha() or ch in ("_", "$"):
            start = i
            i += 1
            while i < n and (source[i].isalnum() or source[i] in ("_", "$")):
                i += 1
            tokens.append(Token("IDENT", source[start:i], line))
            continue

        if ch.isdigit():
            start = i
            i += 1
            while i < n and (source[i].isalnum() or source[i] in (".", "_")):
                i += 1
            tokens.append(Token("NUMBER", source[start:i], line))
            continue

        matched_op = None
        for op in ("===", "!==", "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "..."):
            if source.startswith(op, i):
                matched_op = op
                break
        if matched_op:
            tokens.append(Token("OP", matched_op, line))
            i += len(matched_op)
            continue

        tokens.append(Token("PUNCT", ch, line))
        i += 1

    return tokens


def _find_matching(tokens: list[Token], open_idx: int) -> int:
    open_ch = tokens[open_idx].value
    close_ch = {"(": ")", "{": "}", "[": "]"}[open_ch]
    depth = 0
    for idx in range(open_idx, len(tokens)):
        v = tokens[idx].value
        if v == open_ch:
            depth += 1
        elif v == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    return len(tokens) - 1


def _unquote(s: str) -> str:
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"', "`"):
        return s[1:-1]
    return s


def _normalize_module_path(mod: str) -> str:
    m = mod.strip().replace("\\", "/")
    for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
        if m.endswith(ext):
            m = m[: -len(ext)]
            break
    if m.endswith("/index"):
        m = m[:-6]
    return m


def _is_relative_or_local_module(mod: str) -> bool:
    return mod.startswith((".", "@/", "~/", "src/"))


def _is_external_io_module(mod: str) -> bool:
    if mod in EXTERNAL_IO_PACKAGES:
        return True
    if any(mod.startswith(p) for p in EXTERNAL_IO_PREFIXES):
        return True
    if not _is_relative_or_local_module(mod):
        return True
    return False


def _is_helper_name(name: str) -> bool:
    clean = name.lstrip("_").lower()
    return bool(clean) and any(clean.startswith(p) for p in HELPER_PREFIXES)


def _tokens_to_expr(toks: list[Token]) -> str:
    return "".join(t.value for t in toks).strip()


def _parse_waivers(source: str) -> dict[int, list[tuple[str, str]]]:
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
    for ln in (line, line - 1, test_start_line, test_start_line - 1):
        for w_rule, reason in waivers_by_line.get(ln, ()):
            if w_rule == rule_id:
                return (ln, reason)
    return None


def _extract_imports(tokens: list[Token]) -> TSImportInfo:
    info = TSImportInfo()
    n = len(tokens)
    i = 0
    while i < n:
        tok = tokens[i]
        if tok.kind == "IDENT" and tok.value == "import":
            j = i + 1
            if j < n and tokens[j].value == "type":
                j += 1
            from_idx = None
            k = j
            while k < n and tokens[k].value != ";":
                if tokens[k].kind == "IDENT" and tokens[k].value == "from" and k + 1 < n and tokens[k + 1].kind == "STRING":
                    from_idx = k
                    break
                if k > j + 80:
                    break
                k += 1
            if from_idx is not None:
                raw_mod = _unquote(tokens[from_idx + 1].value)
                norm_mod = _normalize_module_path(raw_mod)
                clause = tokens[j:from_idx]
                if not _is_external_io_module(raw_mod):
                    _parse_import_clause(clause, norm_mod, info)
                i = from_idx + 2
                continue

        if tok.kind == "IDENT" and tok.value in ("const", "let", "var"):
            eq_idx = None
            for k in range(i + 1, min(n, i + 40)):
                if tokens[k].value == "=":
                    eq_idx = k
                    break
                if tokens[k].value == ";":
                    break
            if (
                eq_idx is not None
                and eq_idx + 3 < n
                and tokens[eq_idx + 1].value == "require"
                and tokens[eq_idx + 2].value == "("
                and tokens[eq_idx + 3].kind == "STRING"
            ):
                raw_mod = _unquote(tokens[eq_idx + 3].value)
                norm_mod = _normalize_module_path(raw_mod)
                if not _is_external_io_module(raw_mod):
                    lhs = tokens[i + 1 : eq_idx]
                    if lhs and lhs[0].value == "{":
                        for t in lhs:
                            if t.kind == "IDENT":
                                info.named_imports[t.value] = (norm_mod, t.value)
                    elif len(lhs) == 1 and lhs[0].kind == "IDENT":
                        info.namespace_imports[lhs[0].value] = norm_mod
                i = eq_idx + 4
                continue
        i += 1
    return info


def _parse_import_clause(clause: list[Token], norm_mod: str, info: TSImportInfo) -> None:
    m = len(clause)
    i = 0
    while i < m:
        t = clause[i]
        if t.value == "*":
            if i + 2 < m and clause[i + 1].value == "as" and clause[i + 2].kind == "IDENT":
                info.namespace_imports[clause[i + 2].value] = norm_mod
                i += 3
                continue
        elif t.value == "{":
            close = _find_matching(clause, i)
            inner = clause[i + 1 : close]
            p = 0
            while p < len(inner):
                if inner[p].value == "," or inner[p].value == "type":
                    p += 1
                    continue
                if inner[p].kind == "IDENT":
                    orig = inner[p].value
                    local = orig
                    if p + 2 < len(inner) and inner[p + 1].value == "as" and inner[p + 2].kind == "IDENT":
                        local = inner[p + 2].value
                        p += 3
                    else:
                        p += 1
                    info.named_imports[local] = (norm_mod, orig)
                    continue
                p += 1
            i = close + 1
            continue
        elif t.kind == "IDENT" and t.value != "as":
            info.namespace_imports[t.value] = norm_mod
            info.named_imports[t.value] = (norm_mod, t.value)
        i += 1


def _collect_local_helpers(tokens: list[Token]) -> set[str]:
    helpers: set[str] = set()
    n = len(tokens)
    i = 0
    while i < n:
        if tokens[i].kind == "IDENT" and tokens[i].value == "function" and i + 2 < n and tokens[i + 1].kind == "IDENT":
            fname = tokens[i + 1].value
            if tokens[i + 2].value == "(":
                p_end = _find_matching(tokens, i + 2)
                b_start = p_end + 1
                while b_start < n and tokens[b_start].value != "{" and b_start < p_end + 25:
                    b_start += 1
                if b_start < n and tokens[b_start].value == "{":
                    b_end = _find_matching(tokens, b_start)
                    body = tokens[b_start : b_end + 1]
                    if _is_helper_name(fname) or _body_contains_assertion(body):
                        helpers.add(fname)
                    i = b_end + 1
                    continue

        if tokens[i].kind == "IDENT" and tokens[i].value in ("const", "let", "var") and i + 2 < n:
            if tokens[i + 1].kind == "IDENT" and tokens[i + 2].value == "=":
                fname = tokens[i + 1].value
                arrow_idx = None
                for k in range(i + 3, min(n, i + 30)):
                    if tokens[k].value == "=>":
                        arrow_idx = k
                        break
                    if tokens[k].value == ";":
                        break
                if arrow_idx is not None and arrow_idx + 1 < n and tokens[arrow_idx + 1].value == "{":
                    b_end = _find_matching(tokens, arrow_idx + 1)
                    body = tokens[arrow_idx + 1 : b_end + 1]
                    if _is_helper_name(fname) or _body_contains_assertion(body):
                        helpers.add(fname)
                    i = b_end + 1
                    continue
        i += 1
    return helpers


def _body_contains_assertion(body: list[Token]) -> bool:
    for idx, t in enumerate(body):
        if t.kind == "IDENT" and t.value in ("expect", "assert"):
            if idx + 1 < len(body) and body[idx + 1].value in ("(", "."):
                return True
    return False


def _extract_top_level_mocks(tokens: list[Token]) -> list[TSMockInfo]:
    mocks: list[TSMockInfo] = []
    n = len(tokens)
    i = 0
    while i < n:
        if (
            tokens[i].kind == "IDENT"
            and tokens[i].value in ("vi", "jest")
            and i + 3 < n
            and tokens[i + 1].value == "."
            and tokens[i + 2].value == "mock"
            and tokens[i + 3].value == "("
        ):
            p_end = _find_matching(tokens, i + 3)
            inner = tokens[i + 4 : p_end]
            if inner and inner[0].kind == "STRING":
                raw_mod = _unquote(inner[0].value)
                if not _is_external_io_module(raw_mod):
                    norm_mod = _normalize_module_path(raw_mod)
                    uses_orig = any(t.kind == "IDENT" and t.value in ("importOriginal", "requireActual") for t in inner)
                    overridden = _extract_object_keys_in_factory(inner)
                    mocks.append(
                        TSMockInfo(
                            line=tokens[i].line,
                            kind="module_mock",
                            module_path=norm_mod,
                            symbol=None,
                            uses_import_original=uses_orig,
                            overridden_symbols=frozenset(overridden),
                        )
                    )
            i = p_end + 1
            continue
        i += 1
    return mocks


def _extract_object_keys_in_factory(inner: list[Token]) -> set[str]:
    keys: set[str] = set()
    for idx in range(len(inner) - 1):
        if inner[idx].kind == "IDENT" and inner[idx + 1].value == ":":
            keys.add(inner[idx].value)
    return keys


def _split_top_level_args(toks: list[Token]) -> list[list[Token]]:
    args: list[list[Token]] = []
    cur: list[Token] = []
    depth = 0
    for t in toks:
        if t.value in ("(", "{", "["):
            depth += 1
        elif t.value in (")", "}", "]"):
            depth -= 1
        if t.value == "," and depth == 0:
            args.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        args.append(cur)
    return args


def _parse_test_blocks(
    source: str,
    tokens: list[Token],
    local_helpers: set[str],
    top_mocks: list[TSMockInfo],
) -> tuple[dict[str, TSTestBlock], list[TSSkipInfo]]:
    lines = source.splitlines()
    tests: dict[str, TSTestBlock] = {}
    describe_skips: list[TSSkipInfo] = []

    def _scan_region(start: int, end: int, describe_stack: list[str], inherited_skip: TSSkipInfo | None) -> None:
        i = start
        while i < end:
            tok = tokens[i]
            if tok.kind != "IDENT":
                i += 1
                continue

            if tok.value in ("describe", "xdescribe"):
                is_skip = tok.value == "xdescribe"
                is_desc_each = False
                j = i + 1
                while j + 1 < end and tokens[j].value == "." and tokens[j + 1].kind == "IDENT":
                    mod = tokens[j + 1].value
                    if mod == "skip":
                        is_skip = True
                    elif mod in ("each", "for"):
                        is_desc_each = True
                    j += 2
                if is_desc_each and j < end and tokens[j].value == "(":
                    j = _find_matching(tokens, j) + 1
                elif is_desc_each and j < end and tokens[j].kind == "STRING":
                    j += 1
                if j < end and tokens[j].value == "(":
                    p_end = _find_matching(tokens, j)
                    args = _split_top_level_args(tokens[j + 1 : p_end])
                    dname = _unquote(args[0][0].value) if args and args[0] and args[0][0].kind == "STRING" else "describe"
                    skip_obj = TSSkipInfo(line=tok.line, kind="describe_skip") if is_skip else inherited_skip
                    if is_skip:
                        describe_skips.append(TSSkipInfo(line=tok.line, kind=f"describe_skip:{dname}"))
                    cb_brace = None
                    if len(args) >= 2:
                        for k in range(j + 1, p_end):
                            if tokens[k].value == "{":
                                cb_brace = k
                                break
                    if cb_brace is not None:
                        cb_end = _find_matching(tokens, cb_brace)
                        _scan_region(cb_brace + 1, cb_end, [*describe_stack, dname], skip_obj)
                    i = p_end + 1
                    continue

            if tok.value in ("test", "it", "xit", "xtest"):
                if i > start and tokens[i - 1].value == ".":
                    i += 1
                    continue
                is_skip = tok.value in ("xit", "xtest")
                skip_kind = "xit_xtest" if is_skip else ""
                is_todo = False
                is_each = False
                j = i + 1
                while j + 1 < end and tokens[j].value == "." and tokens[j + 1].kind == "IDENT":
                    mod = tokens[j + 1].value
                    if mod in ("skip", "fixme"):
                        is_skip = True
                        skip_kind = f"dot_{mod}"
                    elif mod == "todo":
                        is_todo = True
                        skip_kind = "dot_todo"
                    elif mod in ("each", "for"):
                        is_each = True
                    j += 2

                if is_each and j < end and tokens[j].value == "(":
                    each_end = _find_matching(tokens, j)
                    j = each_end + 1
                elif is_each and j < end and tokens[j].kind == "STRING":
                    j += 1

                if j < end and tokens[j].value == "(":
                    p_end = _find_matching(tokens, j)
                    args = _split_top_level_args(tokens[j + 1 : p_end])
                    if not args:
                        i = p_end + 1
                        continue
                    tname = _unquote(args[0][0].value) if args[0] and args[0][0].kind == "STRING" else f"test@{tok.line}"
                    qual = " > ".join([*describe_stack, tname]) if describe_stack else tname
                    base_qual = qual
                    dup = 2
                    while qual in tests:
                        qual = f"{base_qual}#{dup}"
                        dup += 1

                    end_line = tokens[p_end].line
                    header_slice = "\n".join(lines[max(0, tok.line - 2) : min(len(lines), end_line)])
                    lower_name = tname.lower()
                    is_smoke = (
                        bool(SMOKE_MARKER_RE.search(header_slice))
                        or "smoke" in lower_name
                        or "does not throw" in lower_name
                        or "does_not_throw" in lower_name
                    )

                    block = TSTestBlock(
                        qualname=qual,
                        name=tname,
                        start_line=tok.line,
                        end_line=end_line,
                        is_parametrized=is_each,
                        is_smoke_allowed=is_smoke,
                    )
                    if is_skip or is_todo:
                        block.skips.append(TSSkipInfo(line=tok.line, kind=skip_kind))
                    elif inherited_skip is not None:
                        block.skips.append(inherited_skip)

                    if len(args) >= 2:
                        cb_toks = args[1]
                        _analyze_test_body(cb_toks, block, local_helpers)
                    block.mocks.extend(top_mocks)
                    tests[qual] = block
                    i = p_end + 1
                    continue

            i += 1

    _scan_region(0, len(tokens), [], None)
    return tests, describe_skips


def _is_ts_tautology_pair(lhs_expr: str, rhs_expr: str) -> bool:
    if not lhs_expr or not rhs_expr:
        return False
    return lhs_expr == rhs_expr


def _is_ts_aggregate_arg(arg_toks: list[Token]) -> bool:
    if not arg_toks:
        return False
    if arg_toks[0].value in ("{", "["):
        return True
    if len(arg_toks) == 1 and arg_toks[0].kind == "IDENT":
        low = arg_toks[0].value.lower()
        if any(k in low for k in ("expected", "want", "snapshot", "payload", "order")):
            return True
    return False


def _record_calls_in_tokens(toks: list[Token], block: TSTestBlock) -> None:
    m = len(toks)
    for idx in range(m - 1):
        t = toks[idx]
        if t.kind == "IDENT" and toks[idx + 1].value == "(":
            fname = t.value
            if fname in ("expect", "assert", "if", "for", "while", "switch", "catch", "function", "return"):
                continue
            if idx >= 2 and toks[idx - 1].value == "." and toks[idx - 2].kind == "IDENT":
                block.called_member_pairs.add((toks[idx - 2].value, fname))
            elif idx == 0 or toks[idx - 1].value != ".":
                block.called_symbols.add(fname)


def _analyze_test_body(cb_toks: list[Token], block: TSTestBlock, local_helpers: set[str]) -> None:
    n = len(cb_toks)
    if_assert_lines: set[int] = set()

    i = 0
    while i < n:
        tok = cb_toks[i]

        if (
            tok.kind == "IDENT"
            and tok.value in ("const", "let", "var")
            and i + 4 < n
            and cb_toks[i + 1].kind == "IDENT"
            and cb_toks[i + 2].value == "="
            and cb_toks[i + 3].value == "new"
            and cb_toks[i + 4].kind == "IDENT"
        ):
            block.var_to_class[cb_toks[i + 1].value] = cb_toks[i + 4].value

        if tok.kind == "IDENT" and tok.value == "if" and i + 1 < n and cb_toks[i + 1].value == "(":
            c_end = _find_matching(cb_toks, i + 1)
            cond_toks = cb_toks[i + 2 : c_end]
            body_start = c_end + 1
            if body_start < n and cb_toks[body_start].value == "{":
                b_end = _find_matching(cb_toks, body_start)
                has_else = b_end + 1 < n and cb_toks[b_end + 1].value == "else"
                if not has_else:
                    body_toks = cb_toks[body_start + 1 : b_end]
                    for bt in body_toks:
                        if bt.kind == "IDENT" and bt.value in ("expect", "assert"):
                            if_assert_lines.add(bt.line)
                    cond_str = _tokens_to_expr(cond_toks)
                    if "===" in cond_str or "==" in cond_str:
                        parts = re.split(r"===|==", cond_str, maxsplit=1)
                        if len(parts) == 2:
                            c_lhs, c_rhs = parts[0].strip(), parts[1].strip()
                            body_str = _tokens_to_expr(body_toks)
                            if (
                                f"expect({c_lhs}).toBe({c_rhs})" in body_str
                                or f"expect({c_lhs}).toEqual({c_rhs})" in body_str
                            ):
                                block.tautologies.append(
                                    (
                                        tok.line,
                                        "Conditional-guarded tautology (assertion repeats enclosing if-condition)",
                                    )
                                )

        if tok.kind == "IDENT" and tok.value == "catch":
            j = i + 1
            if j < n and cb_toks[j].value == "(":
                j = _find_matching(cb_toks, j) + 1
            if j < n and cb_toks[j].value == "{":
                c_end = _find_matching(cb_toks, j)
                catch_body = cb_toks[j + 1 : c_end]
                if _ts_catch_swallows(catch_body, local_helpers):
                    block.swallows.append((tok.line, "catch_swallow"))

        if (
            tok.value == "."
            and i + 2 < n
            and cb_toks[i + 1].value == "catch"
            and cb_toks[i + 2].value == "("
        ):
            p_end = _find_matching(cb_toks, i + 2)
            inner = cb_toks[i + 3 : p_end]
            # Exempt fire-and-forget external I/O cleanup (`void fetch(...).catch(() => {})`)
            line_toks = [t.value for t in cb_toks[:i] if t.line == tok.line]
            is_void_io_cleanup = "void" in line_toks and any(
                io_fn in line_toks for io_fn in ("fetch", "close", "destroy", "abort", "disconnect")
            )
            arrow_idx = next((idx for idx, t in enumerate(inner) if t.value == "=>"), None)
            if not is_void_io_cleanup and arrow_idx is not None and arrow_idx + 1 < len(inner):
                if inner[arrow_idx + 1].value == "{":
                    b_end = _find_matching(inner, arrow_idx + 1)
                    if _ts_catch_swallows(inner[arrow_idx + 2 : b_end], local_helpers):
                        block.swallows.append((tok.line, "promise_catch_swallow"))
                elif inner[arrow_idx + 1].value in ("undefined", "null", "true", "false"):
                    block.swallows.append((tok.line, "promise_catch_swallow"))

        if (
            tok.value == "."
            and i + 2 < n
            and cb_toks[i + 1].value == "skip"
            and cb_toks[i + 2].value == "("
        ):
            if i > 0 and cb_toks[i - 1].kind == "IDENT" and cb_toks[i - 1].value not in ("test", "it", "describe"):
                block.skips.append(TSSkipInfo(line=tok.line, kind="ctx_skip"))

        if (
            tok.kind == "IDENT"
            and tok.value in ("vi", "jest")
            and i + 3 < n
            and cb_toks[i + 1].value == "."
            and cb_toks[i + 2].value == "spyOn"
            and cb_toks[i + 3].value == "("
        ):
            p_end = _find_matching(cb_toks, i + 3)
            args = _split_top_level_args(cb_toks[i + 4 : p_end])
            if len(args) >= 2 and args[0] and args[1] and args[1][0].kind == "STRING":
                target_obj = _tokens_to_expr(args[0])
                target_sym = _unquote(args[1][0].value)
                has_override = False
                k = p_end + 1
                while k + 1 < n and cb_toks[k].value == ".":
                    mname = cb_toks[k + 1].value
                    if mname in (
                        "mockReturnValue",
                        "mockReturnValueOnce",
                        "mockImplementation",
                        "mockImplementationOnce",
                        "mockResolvedValue",
                        "mockResolvedValueOnce",
                        "mockRejectedValue",
                        "mockRejectedValueOnce",
                    ):
                        has_override = True
                    k += 2
                    if k < n and cb_toks[k].value == "(":
                        k = _find_matching(cb_toks, k) + 1
                if has_override:
                    block.mocks.append(
                        TSMockInfo(
                            line=tok.line,
                            kind="spy_override",
                            module_path=target_obj,
                            symbol=target_sym,
                        )
                    )

        if (
            tok.kind == "IDENT"
            and i + 5 < n
            and cb_toks[i + 1].value == "."
            and cb_toks[i + 2].kind == "IDENT"
            and cb_toks[i + 3].value == "="
            and cb_toks[i + 4].value in ("vi", "jest")
            and cb_toks[i + 5].value == "."
        ):
            block.mocks.append(
                TSMockInfo(
                    line=tok.line,
                    kind="direct_assign",
                    module_path=tok.value,
                    symbol=cb_toks[i + 2].value,
                )
            )

        if tok.kind == "IDENT" and tok.value == "expect":
            j = i + 1
            if j + 1 < n and cb_toks[j].value == "." and cb_toks[j + 1].value == "soft":
                j += 2
            if j < n and cb_toks[j].value == "(":
                p_end = _find_matching(cb_toks, j)
                subject_toks = cb_toks[j + 1 : p_end]
                _record_calls_in_tokens(subject_toks, block)
                subject_expr = _tokens_to_expr(subject_toks)
                k = p_end + 1
                negated = False
                is_rejects = False
                matcher_name = ""
                matcher_args: list[list[Token]] = []
                while k + 1 < n and cb_toks[k].value == "." and cb_toks[k + 1].kind == "IDENT":
                    step = cb_toks[k + 1].value
                    k += 2
                    if step == "not":
                        negated = True
                        continue
                    if step == "resolves":
                        continue
                    if step == "rejects":
                        is_rejects = True
                        continue
                    matcher_name = step
                    if k < n and cb_toks[k].value == "(":
                        m_end = _find_matching(cb_toks, k)
                        matcher_args = _split_top_level_args(cb_toks[k + 1 : m_end])
                        k = m_end + 1
                    break

                if matcher_name:
                    ai = _classify_ts_expect(tok.line, subject_expr, matcher_name, matcher_args, negated, is_rejects)
                    block.assertions.append(ai)
                    if ai.is_tautology:
                        block.tautologies.append((tok.line, "Tautological expect() assertion always passes"))
                i = k
                continue

        if tok.kind == "IDENT" and tok.value == "assert" and (i == 0 or cb_toks[i - 1].value != "."):
            if i + 1 < n and cb_toks[i + 1].value == "(":
                p_end = _find_matching(cb_toks, i + 1)
                _record_calls_in_tokens(cb_toks[i + 2 : p_end], block)
                args = _split_top_level_args(cb_toks[i + 2 : p_end])
                arg0 = _tokens_to_expr(args[0]) if args else ""
                taut = arg0 in ("true", "1")
                block.assertions.append(
                    TSAssertionInfo(
                        line=tok.line,
                        tier=TIER_WEAK,
                        matcher="assert",
                        subject=arg0,
                        is_tautology=taut,
                    )
                )
                if taut:
                    block.tautologies.append((tok.line, "Tautological assert(true) always passes"))
                i = p_end + 1
                continue
            elif i + 3 < n and cb_toks[i + 1].value == "." and cb_toks[i + 2].kind == "IDENT" and cb_toks[i + 3].value == "(":
                mname = cb_toks[i + 2].value
                p_end = _find_matching(cb_toks, i + 3)
                args = _split_top_level_args(cb_toks[i + 4 : p_end])
                arg0 = _tokens_to_expr(args[0]) if args else ""
                arg1 = _tokens_to_expr(args[1]) if len(args) >= 2 else ""
                taut = (mname == "ok" and arg0 in ("true", "1")) or (
                    mname in ("equal", "strictEqual", "deepEqual", "deepStrictEqual") and _is_ts_tautology_pair(arg0, arg1)
                )
                tier = TIER_WEAK if mname == "ok" else TIER_CONCRETE
                block.assertions.append(
                    TSAssertionInfo(
                        line=tok.line,
                        tier=tier,
                        matcher=f"assert.{mname}",
                        subject=arg0,
                        is_aggregate=len(args) >= 2 and _is_ts_aggregate_arg(args[1]),
                        is_tautology=taut,
                    )
                )
                if taut:
                    block.tautologies.append((tok.line, f"Tautological assert.{mname}() always passes"))
                i = p_end + 1
                continue

        if tok.kind == "IDENT" and i + 1 < n and cb_toks[i + 1].value == "(":
            fname = tok.value
            if fname not in ("expect", "assert", "if", "for", "while", "switch", "catch", "function", "return"):
                if fname in local_helpers or _is_helper_name(fname):
                    block.helper_calls.append((tok.line, fname))
                if i >= 2 and cb_toks[i - 1].value == "." and cb_toks[i - 2].kind == "IDENT":
                    block.called_member_pairs.add((cb_toks[i - 2].value, fname))
                elif i == 0 or cb_toks[i - 1].value != ".":
                    block.called_symbols.add(fname)

        i += 1

    non_taut = [a for a in block.assertions if not a.is_tautology]
    if non_taut and block.helper_count == 0 and all(a.line in if_assert_lines for a in non_taut):
        first_ln = non_taut[0].line
        if not any(ln == first_ln for ln, _ in block.tautologies):
            block.tautologies.append(
                (first_ln, "All assertions in test are guarded by an if-branch with no else fallback")
            )


def _classify_ts_expect(
    line: int,
    subject_expr: str,
    matcher: str,
    args: list[list[Token]],
    negated: bool,
    is_rejects: bool,
) -> TSAssertionInfo:
    arg0_expr = _tokens_to_expr(args[0]) if args else ""

    if not negated:
        if matcher in ("toBe", "toEqual", "toStrictEqual") and _is_ts_tautology_pair(subject_expr, arg0_expr):
            return TSAssertionInfo(line=line, tier=TIER_WEAK, matcher=matcher, subject=subject_expr, is_tautology=True)
        if matcher == "toBeTruthy" and subject_expr in ("true", "1"):
            return TSAssertionInfo(line=line, tier=TIER_WEAK, matcher=matcher, subject=subject_expr, is_tautology=True)
        if matcher == "toBeDefined" and subject_expr in ("true", "false", "1", "0", "''", '""', "{}", "[]"):
            return TSAssertionInfo(line=line, tier=TIER_WEAK, matcher=matcher, subject=subject_expr, is_tautology=True)

    if negated and matcher in ("toBeNull", "toBeUndefined"):
        return TSAssertionInfo(line=line, tier=TIER_WEAK, matcher=f"not.{matcher}", subject=subject_expr)
    if matcher in WEAK_MATCHERS:
        return TSAssertionInfo(line=line, tier=TIER_WEAK, matcher=matcher, subject=subject_expr)
    if matcher in ("toThrow", "toThrowError"):
        if not args or not arg0_expr:
            return TSAssertionInfo(line=line, tier=TIER_WEAK, matcher=f"{matcher}()", subject=subject_expr)
        return TSAssertionInfo(line=line, tier=TIER_CONCRETE, matcher=f"{matcher}(specific)", subject=subject_expr)
    if arg0_expr.startswith(("expect.anything", "expect.any(")):
        return TSAssertionInfo(line=line, tier=TIER_WEAK, matcher=f"{matcher}(expect.any)", subject=subject_expr)

    is_agg = matcher in ("toEqual", "toStrictEqual", "toMatchObject", "toMatchSnapshot", "toMatchInlineSnapshot") and (
        not args or _is_ts_aggregate_arg(args[0]) or matcher.endswith("Snapshot")
    )
    if matcher in CONCRETE_MATCHERS or is_rejects:
        return TSAssertionInfo(
            line=line,
            tier=TIER_CONCRETE,
            matcher=f"not.{matcher}" if negated else matcher,
            subject=subject_expr,
            is_aggregate=is_agg,
        )

    return TSAssertionInfo(
        line=line,
        tier=TIER_CONCRETE,
        matcher=f"not.{matcher}" if negated else matcher,
        subject=subject_expr,
    )


def _ts_catch_swallows(catch_body: list[Token], local_helpers: set[str]) -> bool:
    for idx, t in enumerate(catch_body):
        if t.kind == "IDENT":
            if t.value in ("throw", "expect", "assert", "fail"):
                return False
            if t.value in local_helpers or _is_helper_name(t.value):
                if idx + 1 < len(catch_body) and catch_body[idx + 1].value == "(":
                    return False
    return True


def _is_ts_self_mock(mock: TSMockInfo, block: TSTestBlock, imports: TSImportInfo) -> bool:
    if mock.kind == "module_mock":
        called_from_this_module: set[str] = set()
        for sym in block.called_symbols:
            imp = imports.named_imports.get(sym)
            if imp and _modules_match(imp[0], mock.module_path):
                called_from_this_module.add(imp[1])
        for obj, member in block.called_member_pairs:
            ns_mod = imports.namespace_imports.get(obj)
            if ns_mod and _modules_match(ns_mod, mock.module_path):
                called_from_this_module.add(member)

        if not called_from_this_module:
            return False

        if mock.uses_import_original:
            return bool(called_from_this_module & mock.overridden_symbols)

        return True

    if mock.kind in ("spy_override", "direct_assign") and mock.symbol:
        target_obj = mock.module_path
        target_sym = mock.symbol
        if target_obj in ("global", "globalThis", "window", "console", "Date", "Math", "process", "axios", "fs", "http"):
            return False
        if (target_obj, target_sym) in block.called_member_pairs:
            return True
        ns_mod = imports.namespace_imports.get(target_obj)
        if ns_mod:
            for sym in block.called_symbols:
                imp = imports.named_imports.get(sym)
                if imp and imp[1] == target_sym and _modules_match(imp[0], ns_mod):
                    return True
        return False

    return False


def _modules_match(mod_a: str, mod_b: str) -> bool:
    if mod_a == mod_b:
        return True
    return mod_a.split("/")[-1] == mod_b.split("/")[-1]


def _detect_ts_weakening(before: TSTestBlock, after: TSTestBlock) -> list[tuple[int, str]]:
    weakenings: list[tuple[int, str]] = []
    before_max: dict[str, int] = {}
    for a in before.assertions:
        if not a.is_tautology:
            before_max[a.subject] = max(before_max.get(a.subject, 0), a.tier)

    after_max: dict[str, int] = {}
    for a in after.assertions:
        if not a.is_tautology:
            after_max[a.subject] = max(after_max.get(a.subject, 0), a.tier)

    reported: set[str] = set()
    for a in after.assertions:
        if a.is_tautology:
            continue
        b_max = before_max.get(a.subject, 0)
        a_max = after_max.get(a.subject, 0)
        if b_max >= TIER_CONCRETE and a_max < b_max and a.tier < b_max:
            if a.subject not in reported:
                reported.add(a.subject)
                weakenings.append(
                    (
                        a.line,
                        f"Assertion precision weakened from concrete matcher to weaker check ({a.matcher})",
                    )
                )

    if not weakenings and after.concrete_count < before.concrete_count and after.weak_count > before.weak_count:
        removed_concrete = [
            subj for subj, tier in before_max.items() if tier >= TIER_CONCRETE and after_max.get(subj, 0) == 0
        ]
        for a in after.assertions:
            if a.tier == TIER_WEAK and not a.is_tautology and a.subject:
                if any(rs.startswith(f"{a.subject}.") or rs.startswith(f"{a.subject}[") for rs in removed_concrete):
                    weakenings.append(
                        (
                            a.line,
                            f"Field-level concrete assertion replaced by weaker matcher ({a.matcher})",
                        )
                    )
                    break
    return weakenings


def _block_is_modified(block: TSTestBlock, added_lines: frozenset[int], has_before: bool) -> bool:
    if not has_before:
        return True
    if not added_lines:
        return False
    return any(block.start_line <= ln <= block.end_line for ln in added_lines)


def analyze_ts_diff(pair: FileDiffPair) -> tuple[list[Finding], list[WaiverRecord]]:
    """Run hardened TSG-01..05, TSG-07 rules on a TypeScript/JavaScript test file diff."""
    findings: list[Finding] = []
    waivers_used: list[WaiverRecord] = []

    if not pair.after_content:
        return findings, waivers_used

    after_tokens = tokenize_ts(pair.after_content)
    after_imports = _extract_imports(after_tokens)
    after_helpers = _collect_local_helpers(after_tokens)
    after_top_mocks = _extract_top_level_mocks(after_tokens)
    after_tests, after_desc_skips = _parse_test_blocks(pair.after_content, after_tokens, after_helpers, after_top_mocks)
    waivers_by_line = _parse_waivers(pair.after_content)

    before_tests: dict[str, TSTestBlock] = {}
    before_desc_skips: list[TSSkipInfo] = []
    has_before = pair.before_content is not None
    if pair.before_content:
        before_tokens = tokenize_ts(pair.before_content)
        before_helpers = _collect_local_helpers(before_tokens)
        before_top_mocks = _extract_top_level_mocks(before_tokens)
        before_tests, before_desc_skips = _parse_test_blocks(
            pair.before_content, before_tokens, before_helpers, before_top_mocks
        )

    def _record(rule_id: str, category: str, line: int, test_name: str, test_start: int, message: str) -> None:
        w = _find_waiver(waivers_by_line, rule_id, line, test_start)
        if w is not None:
            waivers_used.append(
                WaiverRecord(rule_id=rule_id, file=pair.path, line=w[0], test_name=test_name, reason=w[1])
            )
            return
        findings.append(
            Finding(
                rule_id=rule_id,
                severity="BLOCK",
                category=category,
                file=pair.path,
                line=line,
                test_name=test_name,
                message=message,
            )
        )

    before_desc_kinds = {s.kind for s in before_desc_skips}
    for dsk in after_desc_skips:
        if dsk.kind not in before_desc_kinds:
            dname = dsk.kind.split(":", 1)[1] if ":" in dsk.kind else "describe"
            _record("TSG-03", "skip_marker_added", dsk.line, dname, dsk.line, "Newly added describe.skip / xdescribe block")

    for qualname, a_block in after_tests.items():
        b_block = before_tests.get(qualname)
        is_new = b_block is None
        top_mocks_changed = len(after_top_mocks) > len(before_top_mocks) if has_before else False
        is_modified = is_new or top_mocks_changed or _block_is_modified(a_block, pair.added_lines, has_before)

        weakenings: list[tuple[int, str]] = []
        if b_block is not None:
            weakenings = _detect_ts_weakening(b_block, a_block)
            for ln, detail in weakenings:
                _record("TSG-02", "assertion_weakened", ln, a_block.qualname, a_block.start_line, detail)

        dropped_to_zero = False
        if b_block is not None:
            if b_block.total_assertions >= 1 and a_block.total_assertions == 0:
                dropped_to_zero = True
                _record(
                    "TSG-01",
                    "assertion_dropped_to_zero",
                    a_block.start_line,
                    a_block.qualname,
                    a_block.start_line,
                    f"Existing test lost all assertions ({b_block.total_assertions} -> 0)",
                )
            elif a_block.concrete_count < b_block.concrete_count:
                replaced_by_helper = a_block.helper_count > b_block.helper_count
                refactored_to_param = a_block.is_parametrized and not b_block.is_parametrized
                b_agg = sum(1 for a in b_block.assertions if a.is_aggregate)
                a_agg = sum(1 for a in a_block.assertions if a.is_aggregate)
                b_agg_subjs = {a.subject for a in b_block.assertions if a.is_aggregate and a.subject}
                a_agg_subjs = {a.subject for a in a_block.assertions if a.is_aggregate and a.subject}
                b_all_subjs = [a.subject for a in b_block.assertions if not a.is_tautology and a.subject]

                def _matches_parent_child(parent: str, child: str) -> bool:
                    if (
                        child.startswith(f"{parent}.")
                        or child.startswith(f"{parent}?.")
                        or child.startswith(f"{parent}[")
                    ):
                        return True
                    tail = re.split(r"\??\.", parent)[-1]
                    if tail and len(tail) >= 2:
                        return bool(re.search(rf"(?:^|\??\.){re.escape(tail)}\??\.", child))
                    return False

                new_parent_agg = any(
                    sum(1 for bs in b_all_subjs if _matches_parent_child(parent, bs)) >= 2
                    for parent in (a_agg_subjs - b_agg_subjs)
                )
                consolidated_agg = (a_agg > b_agg) or new_parent_agg
                loss = b_block.concrete_count - a_block.concrete_count
                explained_by_weakening = len(weakenings) >= loss

                if not (replaced_by_helper or refactored_to_param or consolidated_agg or explained_by_weakening):
                    _record(
                        "TSG-01",
                        "concrete_assertion_deleted",
                        a_block.start_line,
                        a_block.qualname,
                        a_block.start_line,
                        (
                            f"Concrete assertions dropped ({b_block.concrete_count} -> {a_block.concrete_count}) "
                            "without helper, parametrize, or aggregate replacement"
                        ),
                    )

        before_skip_kinds = {s.kind for s in b_block.skips} if b_block is not None else set()
        for sk in a_block.skips:
            if sk.kind == "describe_skip":
                continue
            if sk.kind not in before_skip_kinds:
                _record(
                    "TSG-03",
                    "skip_marker_added",
                    sk.line,
                    a_block.qualname,
                    a_block.start_line,
                    f"Newly added test skip/todo marker ({sk.kind})",
                )

        if not is_modified:
            continue

        before_taut_n = len(b_block.tautologies) if b_block is not None else 0
        if len(a_block.tautologies) > before_taut_n or is_new:
            for ln, detail in a_block.tautologies:
                _record("TSG-04", "tautology_assertion", ln, a_block.qualname, a_block.start_line, detail)

        if (
            a_block.total_assertions == 0
            and not a_block.tautologies
            and not dropped_to_zero
            and not a_block.skips
            and not a_block.is_smoke_allowed
        ):
            if is_new or (b_block is not None and b_block.total_assertions > 0):
                _record(
                    "TSG-04",
                    "empty_test",
                    a_block.start_line,
                    a_block.qualname,
                    a_block.start_line,
                    "Test contains zero assertions and no recognized assertion helper call",
                )

        before_sw_n = len(b_block.swallows) if b_block is not None else 0
        if len(a_block.swallows) > before_sw_n or is_new:
            for ln, sw_kind in a_block.swallows:
                _record(
                    "TSG-05",
                    "broad_catch_swallow",
                    ln,
                    a_block.qualname,
                    a_block.start_line,
                    f"Broad catch block swallows errors without throwing or asserting ({sw_kind})",
                )

        before_mock_keys = (
            {(m.kind, m.module_path, m.symbol) for m in b_block.mocks} if b_block is not None else set()
        )
        seen_reported_mocks: set[tuple[int, str, str | None]] = set()
        for mock in a_block.mocks:
            if not is_new and (mock.kind, mock.module_path, mock.symbol) in before_mock_keys:
                continue
            mkey = (mock.line, mock.module_path, mock.symbol)
            if mkey in seen_reported_mocks:
                continue
            if _is_ts_self_mock(mock, a_block, after_imports):
                seen_reported_mocks.add(mkey)
                _record(
                    "TSG-07",
                    "symbol_self_mock",
                    mock.line,
                    a_block.qualname,
                    a_block.start_line,
                    "Mock replaces the exact imported SUT symbol invoked by this test",
                )

    return findings, waivers_used

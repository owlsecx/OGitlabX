from __future__ import annotations

import json
import re
import textwrap
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .configuration import CONFIG

class Ref(str):
    """A value that references the environment / a file instead of a literal (ENV['X'], File.read)."""


def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]


def is_literal_secret(v: Any) -> bool:
    if isinstance(v, Ref) or not isinstance(v, str):
        return False
    s = v.strip()
    if not s or s.lower() in ("nil", "none", "null"):
        return False
    if re.fullmatch(r"<[^>]*>|\$\{?[A-Z_][A-Z0-9_]*\}?|%\{[^}]*\}|\*+|x+|changeme_placeholder", s, re.I):
        return False
    return True


def tb(v: Any) -> Optional[bool]:
    """Ruby/YAML/TOML truthiness → bool or None when unknown."""
    if isinstance(v, bool):
        return v
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return v != 0
    s = str(v).strip().strip("'\"").lower()
    if s in ("true", "yes", "on", "1", "enabled"):
        return True
    if s in ("false", "no", "off", "0", "disabled", "nil", ""):
        return False
    return None


def to_int(v: Any) -> Optional[int]:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    try:
        s = str(v).strip().strip("'\"")
        if re.fullmatch(r"0[0-7]+", s):
            return int(s, 8)
        return int(float(s))
    except (TypeError, ValueError):
        return None


def as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return list(v)
    if isinstance(v, str):
        return [x.strip() for x in re.split(r"[,\s]+", v) if x.strip()]
    return [v]


def url_scheme(u: Any) -> str:
    try:
        return urlsplit(str(u).strip().strip("'\"")).scheme.lower()
    except ValueError:
        return ""


def url_host(u: Any) -> str:
    try:
        return (urlsplit(str(u).strip().strip("'\"")).hostname or "").lower()
    except ValueError:
        return ""


def is_any_addr(h: Any) -> bool:
    s = str(h or "").strip().strip("'\"").lower()
    if not s:
        return False
    if s in ("*", "0.0.0.0", "::", "[::]", "0.0.0.0/0", "::/0"):
        return True
    if re.fullmatch(r":\d+", s) or re.fullmatch(r"(0\.0\.0\.0|\*|\[::\]|::):\d+", s):
        return True
    return False


def is_network_bind(h: Any) -> bool:
    s = str(h or "").strip().strip("'\"").lower()
    if not s or s.startswith("unix") or s.startswith("/"):
        return False
    host = s
    m = re.fullmatch(r"\[?([^\]]*)\]?:(\d+)", s)
    if m and s.count(":") <= 1 or (m and s.startswith("[")):
        host = m.group(1)
    if host in ("", "*", "0.0.0.0", "::"):
        return True
    return not (host in ("localhost", "::1") or host.startswith("127."))


def open_cidr(v: Any) -> bool:
    return any(str(x).strip() in ("0.0.0.0/0", "::/0", "0.0.0.0", "*", "0/0") for x in as_list(v))


def rbk(key: str) -> str:
    """Render a dotted key in gitlab.rb syntax: gitlab_rails.smtp_password → gitlab_rails['smtp_password']."""
    parts = key.split(".")
    if len(parts) == 1:
        return parts[0]
    return parts[0] + "".join("['" + p + "']" for p in parts[1:])


def short(v: Any, n: int = 60) -> str:
    s = json.dumps(v, default=str) if isinstance(v, (list, dict)) else str(v)
    return s if len(s) <= n else s[:n - 1] + "…"


class ParseError(Exception):
    pass


_RB_TOKEN_RE = re.compile(r"\s+|#[^\n]*" r"|(?P<sq>'(?:[^'\\]|\\.)*')" r"|(?P<dq>\"(?:[^\"\\]|\\.)*\")"
    r"|(?P<arrow>=>)" r"|(?P<punct>[\[\]{}(),=])" r"|(?P<keysym>[A-Za-z_][A-Za-z0-9_]*:(?!:))"
    r"|(?P<sym>:[A-Za-z_][A-Za-z0-9_?!]*|:\"[^\"]*\"|:'[^']*')"
    r"|(?P<num>-?0[xX][0-9a-fA-F]+|-?\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?)"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*(?:(?:\.|::)[A-Za-z_][A-Za-z0-9_?!]*)*[?!]?)" r"|(?P<other>.)", re.S)


def _unquote(tok: str) -> str:
    q = tok[0]
    body = tok[1:-1]
    if q == "'":
        return body.replace("\\'", "'").replace("\\\\", "\\")
    return (body.replace('\\"', '"').replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\"))


def rb_tokens(text: str) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    for m in _RB_TOKEN_RE.finditer(text):
        kind = m.lastgroup
        if kind is None:
            continue
        out.append((kind, m.group(kind)))
    return out


class RbParser:
    def __init__(self, text: str) -> None:
        self.t = rb_tokens(text)
        self.i = 0

    def peek(self) -> Tuple[str, str]:
        return self.t[self.i] if self.i < len(self.t) else ("eof", "")

    def take(self) -> Tuple[str, str]:
        tok = self.peek()
        self.i += 1
        return tok

    def _balanced(self, open_c: str, close_c: str) -> str:
        depth, parts = 1, []
        while depth:
            k, v = self.take()
            if k == "eof":
                raise ParseError("unbalanced " + open_c)
            if v == open_c:
                depth += 1
            elif v == close_c:
                depth -= 1
                if not depth:
                    break
            parts.append(v)
        return " ".join(parts)

    def value(self) -> Any:
        k, v = self.take()
        if k in ("sq", "dq"):
            s = _unquote(v)
            # string concatenation 'a' 'b' or 'a' + 'b'
            while self.peek()[0] in ("sq", "dq") or self.peek()[1] == "+":
                if self.peek()[1] == "+":
                    self.take()
                k2, v2 = self.take()
                s += _unquote(v2) if k2 in ("sq", "dq") else v2
            if k == "dq" and "#{" in s:
                return Ref(s)
            return s
        if k == "num":
            n = v.replace("_", "")
            if re.fullmatch(r"-?0[0-7]+", n):
                return int(n, 8)
            if n.lower().startswith(("0x", "-0x")):
                return int(n, 16)
            return float(n) if any(c in n for c in ".eE") else int(n)
        if k == "sym":
            return v[1:].strip("'\"")
        if v == "[":
            return self.array()
        if v == "{":
            return self.hash()
        if k == "ident":
            low = v.lower()
            if low == "true":
                return True
            if low == "false":
                return False
            if low == "nil":
                return None
            # ENV['X'], ENV.fetch('X'), File.read('/x').strip, Gitlab::Secrets…
            ref = v
            while self.peek()[1] in ("[", "("):
                o = self.take()[1]
                ref += o + self._balanced(o, "]" if o == "[" else ")") + ("]" if o == "[" else ")")
                while self.peek()[0] == "ident" and self.peek()[1].startswith("."):
                    ref += self.take()[1]
            # method chains like .strip / .to_i
            return Ref(ref)
        if v == "<<" or k == "other" and v == "<":
            raise ParseError("heredoc")
        raise ParseError("unexpected token " + v)

    def array(self) -> List[Any]:
        out: List[Any] = []
        while True:
            if self.peek()[1] == "]":
                self.take()
                return out
            out.append(self.value())
            k, v = self.take()
            if v == "]":
                return out
            if v != ",":
                raise ParseError("expected , in array")

    def hash(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        while True:
            if self.peek()[1] == "}":
                self.take()
                return out
            k, v = self.take()
            if k == "keysym":
                key = v[:-1]
            else:
                if k in ("sq", "dq"):
                    key = _unquote(v)
                elif k == "sym":
                    key = v[1:].strip("'\"")
                elif k in ("num", "ident"):
                    key = v
                else:
                    raise ParseError("bad hash key " + v)
                if self.peek()[0] == "arrow":
                    self.take()
                elif self.peek()[1] == ":" or (self.peek()[0] == "other" and self.peek()[1] == ":"):
                    self.take()
                else:
                    raise ParseError("expected => in hash")
            out[str(key)] = self.value()
            k, v = self.take()
            if v == "}":
                return out
            if v != ",":
                raise ParseError("expected , in hash")


def rb_value(text: str) -> Any:
    text = text.strip()
    if text.endswith(";"):
        text = text[:-1]
    p = RbParser(text)
    v = p.value()
    # trailing method calls (.freeze, .to_s) or modifiers are tolerated
    rest = [tok for tok in p.t[p.i:] if tok[0] not in ("eof",)]
    if rest and rest[0][1] not in ("if", "unless") and not rest[0][1].startswith("."):
        raise ParseError("trailing tokens")
    return v


def strip_rb_comment(line: str) -> str:
    q: Optional[str] = None
    esc = False
    for i, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if ch == "\\":
            esc = True
            continue
        if q:
            if ch == q:
                q = None
        elif ch in "'\"":
            q = ch
        elif ch == "#":
            return line[:i]
    return line


def bracket_depth(s: str) -> int:
    d = 0
    q: Optional[str] = None
    esc = False
    for ch in s:
        if esc:
            esc = False
            continue
        if ch == "\\":
            esc = True
            continue
        if q:
            if ch == q:
                q = None
            continue
        if ch in "'\"":
            q = ch
        elif ch in "[{(":
            d += 1
        elif ch in "]})":
            d -= 1
    return d


_HEREDOC_RE = re.compile(r"<<([-~]?)(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")


_ASSIGN_RE = re.compile(r"^\s*([a-z_][a-z0-9_]*)((?:\s*\[\s*(?:'[^']*'|\"[^\"]*\"|:[A-Za-z_]\w*)\s*\])*)\s*=(?![=~>])\s*(.*)$",
                        re.S)


_CALL_RE = re.compile(r"^\s*([a-z_][a-z0-9_]*)\s*(?:\(\s*(.*?)\s*\)|\s+(.+?))\s*$", re.S)


_SUBKEY_RE = re.compile(r"\[\s*(?:'([^']*)'|\"([^\"]*)\"|:([A-Za-z_]\w*))\s*\]")


def iter_statements(text: str) -> List[Tuple[int, str]]:
    """Yield (line_no, logical statement) with comments removed, multi-line literals and heredocs joined."""
    lines = text.splitlines()
    out: List[Tuple[int, str]] = []
    i = 0
    while i < len(lines):
        raw = strip_rb_comment(lines[i])
        if not raw.strip():
            i += 1
            continue
        start = i + 1
        stmt = raw
        hm = _HEREDOC_RE.search(stmt)
        if hm and not re.search(r"['\"][^'\"]*<<", stmt[:hm.start() + 1]):
            tag = hm.group(3)
            body: List[str] = []
            i += 1
            while i < len(lines) and lines[i].strip() != tag:
                body.append(lines[i])
                i += 1
            text_body = textwrap.dedent("\n".join(body))
            stmt = stmt[:hm.start()] + json.dumps(text_body, ensure_ascii=False) + stmt[hm.end():]
            stmt = re.sub(r"YAML\.(?:safe_)?load\s*\(?\s*(\"(?:[^\"\\]|\\.)*\")\s*\)?", r"\1", stmt)
            i += 1
            out.append((start, stmt))
            continue
        depth = bracket_depth(stmt)
        while (depth > 0 or stmt.rstrip().endswith((",", "\\", "=", "=>", "+"))) and i + 1 < len(lines):
            i += 1
            nxt = strip_rb_comment(lines[i])
            stmt = stmt.rstrip().rstrip("\\") + " " + nxt.strip()
            depth = bracket_depth(stmt)
        out.append((start, stmt))
        i += 1
    return out


def parse_gitlab_rb(text: str) -> Tuple[List[Tuple[str, Any, int]], List[Tuple[int, str]]]:
    """Return ([(dotted_key, value, line)], [(line, unparsable statement)])."""
    assigns: List[Tuple[str, Any, int]] = []
    bad: List[Tuple[int, str]] = []
    for ln, stmt in iter_statements(text):
        m = _ASSIGN_RE.match(stmt)
        if m:
            base, subs, rhs = m.group(1), m.group(2) or "", m.group(3)
            keys = [base] + [a or b or c for a, b, c in _SUBKEY_RE.findall(subs)]
            try:
                val = rb_value(rhs)
            except (ParseError, IndexError, ValueError):
                val = Ref(rhs.strip())
                bad.append((ln, stmt.strip()[:120]))
            assigns.append((".".join(keys), val, ln))
            continue
        m = _CALL_RE.match(stmt)
        if m and m.group(1) not in ("if", "unless", "end", "else", "require", "begin", "rescue", "do"):
            arg = m.group(2) if m.group(2) is not None else m.group(3)
            try:
                val = rb_value(arg or "nil")
            except (ParseError, IndexError, ValueError):
                bad.append((ln, stmt.strip()[:120]))
                continue
            assigns.append((m.group(1), val, ln))
            continue
        if not re.match(r"^\s*(end|else|elsif|if|unless|require|begin|rescue|ensure|do|\}|\])\b", stmt):
            bad.append((ln, stmt.strip()[:120]))
    return assigns, bad

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from .value_helpers import ParseError, Ref, iter_statements, rb_value

def yaml_scalar(v: str) -> Any:
    v = v.strip()
    if not v:
        return None
    if (v[0] == v[-1]) and v[0] in "'\"" and len(v) >= 2:
        return v[1:-1]
    low = v.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~", "nil"):
        return None
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    if re.fullmatch(r"-?\d+\.\d+", v):
        return float(v)
    if v.startswith("[") and v.endswith("]"):
        return [yaml_scalar(x) for x in v[1:-1].split(",") if x.strip()]
    if v.startswith("<%=") and v.endswith("%>"):
        return Ref(v)
    return v


def _yaml_strip_comment(s: str) -> str:
    q: Optional[str] = None
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = None
        elif ch in "'\"":
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
    return s.rstrip()


def parse_yaml_lite(text: str) -> Dict[str, Any]:
    """Indentation-based subset: nested mappings, '- ' lists of scalars / mappings, anchors ignored."""
    root: Dict[str, Any] = {}
    stack: List[Tuple[int, Any]] = [(-1, root)]
    lines = text.splitlines()
    for idx, raw in enumerate(lines):
        if not raw.strip() or raw.lstrip().startswith("#") or raw.strip() in ("---", "..."):
            continue
        line = _yaml_strip_comment(raw)
        if not line.strip():
            continue
        ind = len(line) - len(line.lstrip(" "))
        s = line.strip()
        while len(stack) > 1 and stack[-1][0] >= ind and not (s.startswith("- ") and stack[-1][0] == ind and
                                                               isinstance(stack[-1][1], list)):
            stack.pop()
        parent = stack[-1][1]
        if s.startswith("- ") or s == "-":
            item = s[2:].strip() if s != "-" else ""
            if not isinstance(parent, list):
                continue
            if re.match(r"^[^'\"\s][^:]*:\s", item + " ") and not item.startswith("{"):
                k, _, v = item.partition(":")
                d: Dict[str, Any] = {}
                parent.append(d)
                stack.append((ind, d))
                if v.strip():
                    d[k.strip()] = yaml_scalar(v)
                else:
                    sub: Dict[str, Any] = {}
                    d[k.strip()] = sub
                    stack.append((ind + 2, sub))
            else:
                parent.append(yaml_scalar(item))
            continue
        k, sep, v = s.partition(":")
        if not sep or not isinstance(parent, dict):
            continue
        k = k.strip().strip("'\"").lstrip("&*")
        v = v.strip()
        if v and v.split()[0].startswith("&") or v.startswith("<<"):
            v = " ".join(v.split()[1:]) if v.startswith("&") else ""
        if v in ("", "|", ">", "|-", ">-"):
            # look ahead: list or mapping or block scalar
            nxt = next((ln for ln in lines[idx + 1:] if ln.strip() and not ln.lstrip().startswith("#")), "")
            if v in ("|", ">", "|-", ">-"):
                parent[k] = ""
                continue
            if nxt.strip().startswith("- ") or nxt.strip() == "-":
                lst: List[Any] = []
                parent[k] = lst
                stack.append((ind, lst))
            else:
                dd: Dict[str, Any] = {}
                parent[k] = dd
                stack.append((ind, dd))
        else:
            parent[k] = yaml_scalar(v)
    return root


def parse_toml_lite(text: str) -> Tuple[Dict[str, Any], List[Tuple[int, str]]]:
    """GitLab Runner config.toml subset: [[runners]], [runners.docker], key = value."""
    top: Dict[str, Any] = {"runners": []}
    cur: Dict[str, Any] = top
    bad: List[Tuple[int, str]] = []
    runner: Optional[Dict[str, Any]] = None
    for ln, stmt in iter_statements(text):
        s = stmt.strip()
        m = re.fullmatch(r"\[\[\s*([A-Za-z0-9_.\-]+)\s*\]\]", s)
        if m:
            if m.group(1) == "runners":
                runner = {"_line": ln}
                top["runners"].append(runner)
                cur = runner
            else:
                lst = top.setdefault(m.group(1), [])
                d: Dict[str, Any] = {"_line": ln}
                if isinstance(lst, list):
                    lst.append(d)
                cur = d
            continue
        m = re.fullmatch(r"\[\s*([A-Za-z0-9_.\-]+)\s*\]", s)
        if m:
            parts = m.group(1).split(".")
            if parts[0] == "runners" and runner is not None:
                base: Dict[str, Any] = runner
                parts = parts[1:]
            else:
                base = top
            for p in parts:
                nb = base.setdefault(p, {})
                base = nb if isinstance(nb, dict) else {}
            base.setdefault("_line", ln)
            cur = base
            continue
        m = re.fullmatch(r"\"?([A-Za-z0-9_\-]+)\"?\s*=\s*(.+)", s, re.S)
        if m:
            try:
                val = rb_value(m.group(2).replace("'''", "'").replace('"""', '"'))
            except (ParseError, IndexError, ValueError):
                val = m.group(2).strip()
                bad.append((ln, s[:120]))
            cur[m.group(1)] = val
            cur.setdefault("_lines", {})[m.group(1)] = ln
            continue
        bad.append((ln, s[:120]))
    return top, bad


def load_json_export(text: str) -> Optional[Dict[str, Any]]:
    """Parse `gitlab-ctl show-config` output (pure JSON or text with a JSON body)."""
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else None
    except ValueError:
        pass
    a, b = text.find("{"), text.rfind("}")
    if a < 0 or b <= a:
        return None
    try:
        data = json.loads(text[a:b + 1])
        return data if isinstance(data, dict) else None
    except ValueError:
        return None

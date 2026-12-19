"""Turn indented Cisco-style configuration text into a tree of blocks with line numbers."""

from dataclasses import dataclass, field


@dataclass
class Node:
    text: str  # stripped line text
    line: int  # 1-based line number in the original file
    indent: int
    children: list["Node"] = field(default_factory=list)

    @property
    def words(self) -> list[str]:
        return self.text.split()

    def child(self, prefix: str) -> "Node | None":
        return next((c for c in self.children if c.text.startswith(prefix)), None)

    def children_with(self, prefix: str) -> list["Node"]:
        return [c for c in self.children if c.text.startswith(prefix)]


@dataclass
class Config:
    roots: list[Node]
    lines: list[str]
    banners: list[tuple[str, str, int]]  # (kind, text, line)

    def find(self, prefix: str) -> list[Node]:
        return [n for n in self.roots if n.text.startswith(prefix)]

    def first(self, prefix: str) -> Node | None:
        return next((n for n in self.roots if n.text.startswith(prefix)), None)


def _indent(raw: str) -> int:
    return len(raw) - len(raw.lstrip(" \t"))


def parse_tree(text: str, *, asa: bool = False, comment_prefixes: tuple[str, ...] = ("!",)) -> Config:
    """Build the block tree.

    Banners are collected separately because their text is free-form:
    - IOS: ``banner motd ^C`` ... ``^C`` (the delimiter is ``^C`` or the first character after the type).
    - ASA (``asa=True``): one ``banner motd <text>`` line per banner line, no delimiter.
    """
    raw_lines = text.splitlines()
    roots: list[Node] = []
    stack: list[Node] = []
    banners: list[tuple[str, str, int]] = []
    i = 0
    while i < len(raw_lines):
        raw = raw_lines[i].rstrip("\r")
        stripped = raw.strip()
        lineno = i + 1
        i += 1
        if not stripped or stripped.startswith(comment_prefixes):
            continue

        words = stripped.split(maxsplit=2)
        if words[0] == "banner" and len(words) >= 2 and _indent(raw) == 0:
            kind, rest = words[1], (words[2] if len(words) > 2 else "")
            if asa:
                banners.append((kind, rest.strip(), lineno))
                continue
            delim = "^C" if rest.startswith("^C") else rest[:1]
            body = rest[len(delim):]
            if delim and delim in body:  # whole banner on one line
                banners.append((kind, body[: body.index(delim)].strip(), lineno))
                continue
            collected = [body]
            while i < len(raw_lines):
                nxt = raw_lines[i].rstrip("\r")
                i += 1
                if delim and delim in nxt:
                    collected.append(nxt[: nxt.index(delim)])
                    break
                collected.append(nxt)
            banners.append((kind, "\n".join(collected).strip(), lineno))
            continue

        node = Node(stripped, lineno, _indent(raw))
        while stack and stack[-1].indent >= node.indent:
            stack.pop()
        if stack:
            stack[-1].children.append(node)
        else:
            roots.append(node)
        stack.append(node)
    return Config(roots, raw_lines, banners)

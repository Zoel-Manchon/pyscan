"""The console's page, checked without a browser.

There is no JavaScript toolchain, so nothing else notices a module that
imports a file that is not there. And two rules from the security design are
cheap to hold here: device text is never parsed as HTML, and nothing inline
needs the Content-Security-Policy loosened.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

import pyscan.server

STATIC = Path(pyscan.server.__file__).parent / "static"
MODULES = sorted(STATIC.rglob("*.js"))
IMPORT = re.compile(r"""(?:^|\n)\s*import\s+(?:[^"';]*?\s+from\s+)?["']([^"']+)["']""")
SCREEN = re.compile(r"""^import\s+(\w+)\s+from\s+"\./(\w+)\.js";$""", re.MULTILINE)
HTML_SINKS = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function")


def test_there_is_a_page_to_check() -> None:
    assert (STATIC / "index.html").is_file()
    assert STATIC / "app.js" in MODULES


def test_every_module_import_names_a_file_that_ships() -> None:
    missing = []
    for module in MODULES:
        for target in IMPORT.findall(module.read_text(encoding="utf-8")):
            resolved = (module.parent / target).resolve()
            if not target.startswith(".") or not resolved.is_file():
                missing.append(f"{module.relative_to(STATIC)} imports {target}")
    assert missing == []


NAMED = re.compile(r"""import\s+(\w+\s*,\s*)?\{([^}]*)\}\s*from\s*["']([^"']+)["']""")
DEFAULT = re.compile(r"""import\s+(\w+)\s+from\s*["']([^"']+)["']""")


def _exports(module: Path) -> set[str]:
    text = module.read_text(encoding="utf-8")
    names = set(re.findall(r"export\s+(?:async\s+)?(?:function\*?|const|let|class)\s+(\w+)", text))
    if re.search(r"export\s+default\b", text):
        names.add("default")
    return names


def test_every_imported_name_is_exported() -> None:
    # A browser refuses the whole module, and so the whole console, over one wrong name.
    wrong = []
    for module in MODULES:
        text = module.read_text(encoding="utf-8")
        wanted: list[tuple[str, str]] = [(target, "default") for _, target in DEFAULT.findall(text)]
        for default, names, target in NAMED.findall(text):
            wanted += [(target, name.split(" as ")[0].strip()) for name in names.split(",") if name.strip()]
            if default:
                wanted.append((target, "default"))
        for target, name in wanted:
            if name not in _exports((module.parent / target).resolve()):
                wrong.append(f"{module.relative_to(STATIC)} imports {name} from {target}")
    assert wrong == []


def test_every_screen_module_is_on_the_display_list() -> None:
    index = (STATIC / "js" / "screens" / "index.js").read_text(encoding="utf-8")
    imported = dict(SCREEN.findall(index))
    listed = re.search(r"SCREENS = \[([^\]]*)\]", index)
    assert listed is not None
    on_list = {name.strip() for name in listed.group(1).split(",") if name.strip()}
    screens = {path.stem for path in (STATIC / "js" / "screens").glob("*.js")} - {"index"}
    assert set(imported.values()) == screens
    assert on_list == set(imported)


def test_no_string_is_ever_parsed_as_html() -> None:
    found = [
        f"{module.relative_to(STATIC)}: {sink}"
        for module in MODULES
        for sink in HTML_SINKS
        if sink in module.read_text(encoding="utf-8")
    ]
    assert found == []


class _InlineCode(HTMLParser):
    """Collects what the CSP would refuse: inline scripts, styles and handlers.

    A parser, not a regex, so <SCRIPT>, attributes in any order and any case
    are all seen the way a browser sees them.
    """

    def __init__(self) -> None:
        super().__init__()
        self.found: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        names = {name for name, _ in attrs}
        if tag == "script" and "src" not in names:
            self.found.append("<script> without src")
        if tag == "style":
            self.found.append("<style> element")
        self.found += [f"{name}= on <{tag}>" for name in sorted(names) if name == "style" or name.startswith("on")]


def test_the_page_needs_nothing_inline() -> None:
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    parser = _InlineCode()
    parser.feed(html)
    parser.close()
    assert parser.found == []
    assert "__PYSCAN_SESSION__" in html  # where the per-launch key goes


def test_the_inline_check_sees_what_a_browser_would_run() -> None:
    parser = _InlineCode()
    parser.feed('<SCRIPT>x()</SCRIPT><p OnClick="x()" STYLE="color:red"></p>')
    parser.feed('<style></style><script src="a.js"></script>')
    assert parser.found == ["<script> without src", "onclick= on <p>", "style= on <p>", "<style> element"]

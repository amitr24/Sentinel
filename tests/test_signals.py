"""One hit on an exact line, one near miss and one comment for the code signals rules depend on."""

import time

import pytest

from sentinel.phase0 import RepositoryExtractor, _parse_text, is_secret_file
from sentinel.signals import PATTERNS, extract_signals, strip_comments

HITS = [
    ("route_handler", "python", "@app.get('/x')", "@app.command('/x')"),
    ("route_handler", "java", '@GetMapping("/x")', "@Override"),
    ("route_handler", "go", 'r.HandleFunc("/x", h)', 'r.Header.Get("x")'),
    ("route_handler", "javascript", "app.get('/x', h)", "cache.get('/x')"),
    ("object_id_param", "python", 'request.args.get("user_id")', 'request.args.get("name")'),
    ("object_id_param", "java", "@PathVariable Long id", "@RequestBody Order o"),
    ("object_id_param", "go", "v := mux.Vars(r)", "v := vars(r)"),
    ("object_id_param", "javascript", "f(req.params.id)", "f(req.params.name)"),
    ("lookup_by_client_id", "python", "Order.objects.get(id=pk)", "Order.objects.get(id=user.id)"),
    ("lookup_by_client_id", "java", "repo.findById(id)", "repo.findById(user.getId())"),
    ("lookup_by_client_id", "go", 'db.Where("id = ?", id)', 'db.Where("name = ?", n)'),
    ("lookup_by_client_id", "javascript", "M.findById(req.params.id)", "M.findById(me)"),
    ("admin_route", "java", '@GetMapping("/api/admin/x")', '@GetMapping("/api/x")'),
    ("admin_route", "python", "path('admin/x', v)", "path('x', v)"),
    ("admin_route", "go", 'r.Handle("/api/admin/x", h)', 'r.Handle("/api/x", h)'),
    ("auth_sensitive_route", "java", '@PostMapping("/login")', '@PostMapping("/orders")'),
    ("auth_sensitive_route", "python", "path('reset-password', v)", "path('orders', v)"),
    ("auth_sensitive_route", "go", 'r.HandleFunc("/otp", h)', 'r.HandleFunc("/orders", h)'),
    ("rate_limit_marker", "python", "@ratelimit(5)", "@limit(5)"),
    ("outbound_request_dynamic", "python", "requests.get(feed_url)", 'requests.get("https://a.b")'),
    ("outbound_request_dynamic", "python", 'httpx.get(f"{host}/x")', 'httpx.get(f"https://a/{x}")'),
    ("outbound_request_dynamic", "java", "new URL(target)", 'new URL("https://a.b")'),
    ("outbound_request_dynamic", "go", "http.Get(target)", 'http.Get("https://a.b")'),
    ("outbound_request_dynamic", "javascript", "axios.get(url)", "axios.get('/x')"),
    ("raw_sql_concat", "python", 'c.execute("a \'" + n + "\'")', 'c.execute("a = %s", (n,))'),
    ("raw_sql_concat", "python", 'c.execute(f"""a {n}""")', 'c.execute("""a""")'),
    ("raw_sql_concat", "java", 'em.createQuery("a" + n)', 'em.createQuery("a")'),
    ("raw_sql_concat", "go", 'db.Raw(fmt.Sprintf("a %s", n))', 'db.Raw("a = ?", n)'),
    ("raw_sql_concat", "javascript", 'db.query("a=\'" + n + "\'")', 'db.query("a=?", [n])'),
    ("nosql_query", "go", "c.FindOne(ctx, q)", "c.Read(ctx, q)"),
    ("untyped_request_filter", "go", "var q bson.M", "var q Query"),
    ("untyped_request_filter", "javascript", "c.find(req.body)", "c.find(query)"),
    ("request_body_input", "python", "x = request.form", "x = response.form"),
    ("request_body_input", "java", "@RequestBody Order o", "Order o"),
    ("attr_from_request", "java", "u.setRole(userForm.getRole())", 'u.setRole("user")'),
    ("attr_from_request", "javascript", "Object.assign(u, req.body)", "Object.assign(u, d)"),
    ("serializer_all_fields", "python", "fields = '__all__'", "fields = ('id',)"),
    ("jwt_header_trust", "java", "h.getAlgorithm()", "h.getKeyId()"),
    ("jwt_header_trust", "python", "jwt.decode(t, verify=False)", "jwt.decode(t, key)"),
    ("jwt_header_trust", "go", 'token.Header["kid"]', 'token.Claims["sub"]'),
    ("sensitive_json_field", "go", '`json:"email"`', '`json:"title"`'),
    ("jpa_entity_unfiltered", "java", "@Entity", "@EntityScan"),
    ("json_ignore_marker", "java", "@JsonIgnore", "@JsonProperty"),
    ("llm_client", "python", "m = ChatOpenAI()", "m = Chat()"),
    ("llm_tools_or_agent", "python", "m.bind_tools(t)", "m.bind(t)"),
    ("tool_server", "python", "s = FastMCP('x')", "s = Flask('x')"),
]
# TypeScript has its own table; every JavaScript case applies to it too.
HITS += [
    (name, "typescript", hit, miss)
    for name, language, hit, miss in HITS
    if language == "javascript"
]
COMMENT = dict.fromkeys(("java", "go", "javascript", "typescript"), "// ") | {"python": "# "}


def _lines(name, language, text):
    return [hit.line for hit in extract_signals("src/x", text, language) if hit.name == name]


@pytest.mark.parametrize(("name", "language", "hit", "miss"), HITS)
def test_signal_hits_its_line_and_nothing_else(name, language, hit, miss):
    assert _lines(name, language, f"\n\n{hit}\n") == [3]
    assert _lines(name, language, f"\n\n{miss}\n") == []
    assert _lines(name, language, f"\n\n{COMMENT[language]}{hit}\n") == []


def test_every_language_table_compiles_into_the_checked_languages():
    languages = {language for table in PATTERNS.values() for language in table}
    assert languages <= {"*", "python", "java", "go", "javascript", "typescript"}


def test_comment_markers_inside_strings_do_not_hide_code():
    java = '@RequestMapping("/api/**")\nclass A {\n  // gone\n  x(); /* gone\n gone */ y();\n}\n'
    stripped = strip_comments(java, "java")
    assert "x();" in stripped and "y();" in stripped and "gone" not in stripped
    assert '"/api/**"' in stripped and stripped.count("\n") == java.count("\n")
    script = 'app.use("/api/*", mw)\nM.findById(req.params.id) // "gone"\nf(`//kept`)\n'
    assert _lines("lookup_by_client_id", "javascript", script) == [2]
    assert "gone" not in strip_comments(script, "javascript")
    assert "//kept" in strip_comments(script, "javascript")
    go = "a := `//kept\n/* kept too`\nb() // gone\n"
    assert strip_comments(go, "go").split() == go.replace("// gone", "").split()
    block = 'String s = """\n  //kept "quoted" /* kept\n""";\nb(); // gone\n'
    assert strip_comments(block, "java").split() == block.replace("// gone", "").split()
    assert strip_comments("a(); /* never closed\nb();", "java").split() == ["a();"]


@pytest.mark.parametrize(
    "line",
    [
        "const e = s.replace(/[/*]/g, '');",
        "const u = v.replace(/^https?:\\/\\//, '');",
        "if (/[\"'`]/.test(s)) return /\\/*x/;",
        "const ok = items.some(x => /a//*c*/.test(x));",
        "const half = a / b; const c = d / e;",
    ],
)
def test_a_javascript_pattern_does_not_hide_the_code_after_it(line):
    text = f"{line} M.findById(req.params.id)\nM.findById(req.params.id) // gone\n"
    assert _lines("lookup_by_client_id", "javascript", text) == [1, 2]
    assert "gone" not in strip_comments(text, "javascript")


def test_a_form_feed_does_not_move_the_line_of_a_signal():
    text = "import requests\n\x0c\n# note\nx = 1\nrequests.get(url)\n"
    assert _lines("outbound_request_dynamic", "python", text) == [5]
    assert "note" not in strip_comments(text, "python")


def test_python_strips_docstrings_but_not_strings_in_use():
    text = (
        '"""doc one\nline two"""\n'
        "def f(n):  # note\n"
        "    '''doc three'''\n"
        '    db.execute(f"""select {n}""")\n'
        '    return "a # b"\n'
    )
    stripped = strip_comments(text, "python")
    assert "doc" not in stripped and "note" not in stripped and "line two" not in stripped
    assert 'f"""select {n}"""' in stripped and '"a # b"' in stripped
    assert [len(line) for line in stripped.splitlines()] == [len(x) for x in text.splitlines()]
    # Python 2 cannot be tokenized or parsed, but comments still go.
    assert "note" not in strip_comments('print "a"  # note\nx = 0777 (\n', "python")


@pytest.mark.parametrize(
    ("bases", "body", "found"),
    [
        ("View", "def get(self, request): ...", True),
        ("View", "async def get(self, request): ...", True),
        ("LoginRequiredMixin, View", "def get(self, request): ...", False),
        ("APIView", "permission_classes = [X]\n    def get(self, request): ...", False),
        ("APIView", "@login_required\n    def get(self, request): ...", False),
        ("AuthorMixin, View", "def get(self, request): ...", True),
        ("AuthorizationMixin, View", "def get(self, request): ...", False),
    ],
)
def test_unauthenticated_handlers(bases, body, found):
    text = f"class V({bases}):\n    {body}\n"
    assert bool(_lines("unauthenticated_handler", "python", text)) is found


def _graph(tmp_path, files):
    for name, text in files.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text if isinstance(text, bytes) else text.encode())
    return RepositoryExtractor().extract(tmp_path)


def _edges(graph, kind="IMPORTS"):
    path = {asset.asset_id: asset.path for asset in graph.assets}
    return {
        (path[edge.source_asset_id], path[edge.target_asset_id])
        for edge in graph.edges
        if edge.edge_type.value == kind
    }


def test_javascript_modules_resolve_the_way_typescript_does(tmp_path):
    graph = _graph(
        tmp_path,
        {
            "a.mts": "import './b.js'\nimport {c} from './c.mjs'\n// import x from './dead'\n",
            "b.ts": "",
            "c.mts": "export const c = 1",
            "dead.ts": "",
        },
    )
    assert _edges(graph) == {("a.mts", "b.ts"), ("a.mts", "c.mts")}
    assert {asset.language for asset in graph.assets} == {"typescript"}


def test_python_imports_follow_package_rules(tmp_path):
    graph = _graph(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/logging.py": "",
            "app/main.py": "import logging\nimport pkg.db\npkg.db.run()\n",
            "pkg/__init__.py": "",
            "pkg/db.py": "def run(): ...\n",
            "scripts/tool.py": "import helper\n",
            "scripts/helper.py": "",
        },
    )
    assert _edges(graph) == {("app/main.py", "pkg/db.py"), ("scripts/tool.py", "scripts/helper.py")}
    assert _edges(graph, "CALLS_IN") == {("app/main.py", "pkg/db.py")}


def test_a_program_started_from_a_package_folder_finds_its_neighbors(tmp_path):
    graph = _graph(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/main.py": "import config\nfrom models import User\nimport json\n",
            "app/config.py": "",
            "app/models.py": "",
            "app/json.py": "",
        },
    )
    assert _edges(graph) == {("app/main.py", "app/config.py"), ("app/main.py", "app/models.py")}


def test_java_calls_through_a_variable_are_found_once(tmp_path):
    main = "import a.T;\nclass M { T one; T two;\n void f() { x.two.go(); two.go(); } }\n"
    graph = _graph(tmp_path, {"src/a/T.java": "package a; class T {}", "src/b/M.java": main})
    assert _edges(graph, "CALLS_IN") == {("src/b/M.java", "src/a/T.java")}


def test_a_file_that_was_cut_is_not_called_fully_read(tmp_path):
    line = "app.get('/x', h);"
    graph = _graph(tmp_path, {"min.js": line * 40_000, "ok.js": line})
    cut, whole = graph.assets
    assert cut.parser_status.value == "supported_partial" and graph.snapshot.partial
    assert "route_handler" in cut.features["security_signals"], "its start is still read"
    assert whole.parser_status.value == "supported_full"


def test_a_linked_folder_is_not_scanned(tmp_path):
    import os
    import subprocess

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "private.py").write_text("x = 1\n")
    root = tmp_path / "repo"
    root.mkdir()
    (root / "ok.py").write_text("x = 1\n")
    if os.name == "nt":
        command = ["cmd", "/c", "mklink", "/J", str(root / "link"), str(outside)]
        subprocess.run(command, check=True, capture_output=True)
    else:
        (root / "link").symlink_to(outside, target_is_directory=True)
    assert [asset.path for asset in RepositoryExtractor().extract(root).assets] == ["ok.py"]


def test_only_strings_that_rules_look_for_are_stored(tmp_path):
    text = "class S:\n    fields = '__all__'\n    note = 'private words'\n"
    (asset,) = _graph(tmp_path, {"a.py": text}).assets
    assert "private words" not in asset.model_dump_json() and "__all__" in asset.model_dump_json()


def test_a_duplicate_java_class_is_taken_from_its_own_module_or_not_at_all(tmp_path):
    shared = "package a; class T {}"
    files = {
        "order/src/a/Main.java": "import a.T;\nclass Main {}",
        "order-common/src/a/T.java": shared,
        "billing/src/a/T.java": shared,
    }
    assert not _edges(_graph(tmp_path, files))
    graph = _graph(tmp_path, {"order/src/a/T.java": shared})
    assert _edges(graph) == {("order/src/a/Main.java", "order/src/a/T.java")}


def test_go_routes_start_with_a_slash(tmp_path):
    text = 'package a\nfunc f() { r.Header.Get("Authorization"); viper.Get("db.host") }\n'
    plain = _graph(tmp_path, {"a.go": text}).assets[0]
    assert plain.features["has_route"] is False and plain.features["route_paths"] == []
    routed = _graph(tmp_path, {"a.go": text + 'func g() { m.Get("/users/{id}", h) }\n'}).assets[0]
    assert routed.features["route_paths"] == ["/users/{id}"]


def test_a_byte_order_mark_does_not_hide_a_python_file(tmp_path):
    asset = _graph(tmp_path, {"a.py": b"\xef\xbb\xbfimport flask\nflask.run()\n"}).assets[0]
    assert asset.parser_status.value == "supported_full"
    assert "flask.run" in asset.features["api_symbols"]


def test_files_that_were_not_read_are_reported(tmp_path, monkeypatch):
    deep = "x = " + "(" * 5000 + ")" * 5000
    files = {
        "ok.py": "x = 1\n",
        "deep.py": deep,
        "vendor/lib.go": "package lib",
        ".sentinel/agent-runs/x.json": "{}",
        "big.js": "a()\n" * 200_000,
        "out.json": "{}",
    }
    _graph(tmp_path, files)
    graph = RepositoryExtractor().extract(tmp_path, exclude=[tmp_path / "out.json"])
    assert {asset.path for asset in graph.assets} == {"ok.py", "deep.py", "big.js"}
    notes = " | ".join(graph.snapshot.warnings)
    assert "could not be parsed: deep.py" in notes and "too large to parse fully: big.js" in notes
    assert "third-party: vendor" in notes and ".sentinel" not in notes
    # Sentinel's own files must not change what a rerun looks up.
    (tmp_path / ".sentinel/agent-runs/y.json").write_text("{}")
    assert (
        RepositoryExtractor().extract(tmp_path, exclude=[tmp_path / "out.json"]).digest
        == graph.digest
    )
    limited = RepositoryExtractor(max_files=1).extract(tmp_path)
    assert (
        limited.snapshot.partial and "file limit reached: 3 files" in limited.snapshot.warnings[0]
    )


@pytest.mark.parametrize(
    ("name", "secret"),
    [
        (".env", True),
        ("deploy/.env.production", True),
        ("prod.env", True),
        ("certs/server.KEY", True),
        ("id_rsa", True),
        (".env.example", False),
        ("example.env.sample", False),
        ("keys.py", False),
        ("environment.ts", False),
    ],
)
def test_which_files_exist_to_hold_credentials(name, secret):
    assert is_secret_file(name) is secret


@pytest.mark.parametrize(
    ("name", "language", "unit"),
    [
        ("a.java", "java", "a."),
        ("a.java", "java", "import a.b.C;\n"),
        ("a.java", "java", "@GetMapping("),
        ("a.java", "java", "/*"),
        ("a.go", "go", 'import (\n"a/b"\n'),
        ("a.go", "go", 'import "a/b"\n'),
        ("a.js", "javascript", "import {"),
        ("a.js", "javascript", "import a       "),
        ("a.js", "javascript", "import {a} from './a'\n"),
        ("a.js", "javascript", "const { "),
        ("a.yaml", "yaml", "\n"),
        ("a.yaml", "yaml", "   "),
        ("a.py", "python", "a.b(\n"),
        ("a.js", "javascript", "\\'"),
        ("a.js", "javascript", "\\`"),
        ("a.js", "javascript", "=/["),
        ("a.js", "javascript", "=/a"),
        ("a.go", "go", '\\"'),
        ("a.java", "java", '"""\\'),
        ("a.js", "javascript", " "),
        ("a.yaml", "yaml", "a"),
        ("a.java", "java", "A v1;"),
        ("a.py", "python", "repeat"),
    ],
)
def test_hostile_text_is_parsed_in_linear_time(name, language, unit):
    from pathlib import PurePosixPath

    # What starts it: an open string, an import, a declared type.
    start = {
        "\\'": "'", "\\`": "`", '\\"': '"', " ": "import", "A v1;": "import x.A;\n",
        "repeat": 'x = "',
    }.get(unit, "")  # fmt: skip
    text = start + unit * (100_000 // len(unit)) + (' "' if unit == "repeat" else "")
    if unit == "A v1;":
        text = start + "".join(f"A v{number};\n" for number in range(12_000))
    began = time.perf_counter()
    _parse_text(PurePosixPath(name), text, language)
    extract_signals(name, text, language)
    assert time.perf_counter() - began < 10

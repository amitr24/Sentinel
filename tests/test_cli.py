import json
import os

import pytest

from sentinel.agents.runtime import model_problem
from sentinel.cli import RESUME, RESUME_LIMIT, main
from sentinel.config import get_settings
from sentinel.pipeline import SentinelPipeline


def test_cli_loads_local_env_before_model_and_preserves_existing_key(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    (tmp_path / ".env").write_text("OPENAI_API_KEY=test-file-key\n")
    observed = []

    def capture_runtime(model):
        observed.append(os.environ["OPENAI_API_KEY"])
        raise ValueError("stop before network")

    monkeypatch.setattr("sentinel.cli.DeepAgentsRuntime", capture_runtime)
    with pytest.raises(SystemExit):
        main(["scan", ".", "--model", "openai:test-model"])
    monkeypatch.setenv("OPENAI_API_KEY", "test-shell-key")
    with pytest.raises(SystemExit):
        main(["scan", ".", "--model", "openai:test-model"])
    assert observed == ["test-file-key", "test-shell-key"]


@pytest.fixture
def cli(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    for name in ("OPENAI_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.delenv(name, raising=False)

    def run(*command):
        try:
            code = main([str(item) for item in command])
        except SystemExit as exc:
            code = exc.code
        return code, capsys.readouterr()

    return run


GEMINI = ("--through", "module2", "--model", "google_genai:gemini-2.5-flash")


@pytest.mark.parametrize(
    ("command", "says"),
    [
        (["missing-folder"], "missing-folder does not exist"),
        ([""], "the source is empty"),
        ([".", "--output", "code.py"], "is not a Sentinel result"),
        (["github.com/owner/repo"], "https://github.com/owner/repository"),
        (["https://github.com/owner"], "https://github.com/owner/repository"),
        ([".", "--ref", "main"], "--ref only works with a GitHub address"),
        ([".", "--output", "folder"], "is a folder"),
        ([".", "--max-candidates", "0"], "--max-candidates must be at least 1"),
        ([".", "--max-tokens", "5"], "--max-tokens needs --model"),
        ([".", "--provider-timeout", "nan"], "--provider-timeout must be"),
        ([".", "--through", "module2"], "--model is required"),
        ([".", "--model", "gpt-5"], "provider:model"),
        ([".", "--model", "openai:gpt-5"], "OPENAI_API_KEY is not set"),
        ([".", "--model", "nosuchprovider:x"], "cannot use --model"),
    ],
)
def test_a_mistake_is_explained_in_one_line_before_anything_runs(
    cli, tmp_path, monkeypatch, command, says
):
    (tmp_path / "folder").mkdir()
    (tmp_path / "code.py").write_text("print()\n", encoding="utf-8")
    monkeypatch.setattr(SentinelPipeline, "scan", lambda *_, **__: pytest.fail("scan started"))
    code, printed = cli("scan", *command)
    assert code == 2
    assert says in printed.err.splitlines()[-1]


@pytest.mark.parametrize(
    ("error", "code", "says"),
    [
        (KeyboardInterrupt(), 130, "Stopped; no result was written."),
        (RuntimeError("provider down sk-" + "proj-" + "a1" * 20), 1, "RuntimeError: provider down"),
    ],
)
def test_stopping_and_failing_say_what_to_do_next(cli, sample_repo, monkeypatch, error, code, says):
    def stop(*_, **__):
        raise error

    monkeypatch.setattr(SentinelPipeline, "scan", stop)
    result, printed = cli("scan", sample_repo, *GEMINI, "--output", "out.json")
    assert result == code
    assert says in printed.err and RESUME in printed.err
    assert RESUME_LIMIT not in printed.err, "no limit was set"
    assert "Traceback" not in printed.err and "sk-" + "proj" not in printed.err


def test_a_finished_scan_is_saved_elsewhere_when_the_output_cannot_be_written(
    cli, sample_repo, tmp_path, monkeypatch
):
    out = tmp_path / "out.json"
    scan = SentinelPipeline.scan

    def finish(*args, **options):
        bundle = scan(*args, **options)
        out.mkdir()  # the target became unusable while the scan ran
        return bundle

    monkeypatch.setattr(SentinelPipeline, "scan", finish)
    code, printed = cli("scan", sample_repo, "--output", out)
    saved = tmp_path / ".sentinel/last-result.json"
    assert code == 4 and "Saved to" in printed.err, "a script must not read an older result"
    assert json.loads(saved.read_text(encoding="utf-8"))["candidates"]


def test_repeating_a_scan_of_the_current_folder_gives_the_same_snapshot(
    cli, sample_repo, monkeypatch
):
    monkeypatch.chdir(sample_repo)
    seen = []
    for _ in range(2):
        assert cli("scan", ".", "--output", "result.json")[0] == 0
        bundle = json.loads((sample_repo / "result.json").read_text(encoding="utf-8"))
        seen.append(bundle["graph"]["snapshot"]["snapshot_id"])
    assert seen[0] == seen[1], "the result file is not part of what is scanned"


def test_a_result_is_printed_when_it_cannot_be_saved_anywhere(
    cli, sample_repo, tmp_path, monkeypatch
):
    scan = SentinelPipeline.scan

    def finish(*args, **options):
        bundle = scan(*args, **options)
        (tmp_path / "out.json").mkdir()
        (tmp_path / ".sentinel").write_text("a file, not a folder")
        return bundle

    monkeypatch.setattr(SentinelPipeline, "scan", finish)
    code, printed = cli("scan", sample_repo, "--output", tmp_path / "out.json")
    assert code == 4
    assert json.loads(printed.out)["candidates"]


def test_evaluate_never_replaces_a_scan(cli, sample_repo, tmp_path, monkeypatch):
    assert cli("scan", sample_repo, "--output", "run.json")[0] == 0
    before = (tmp_path / "run.json").read_bytes()
    code, printed = cli("evaluate", "run.json", "--output", tmp_path / "run.json")
    assert code == 2 and "is also an input" in printed.err
    assert (tmp_path / "run.json").read_bytes() == before
    # An unwritable report is printed; it must not take the place of a scan that was saved here.
    saved = tmp_path / ".sentinel/last-result.json"
    saved.parent.mkdir(exist_ok=True)
    saved.write_text("the only copy of a scan")
    monkeypatch.setattr("sentinel.cli._output_problem", lambda _: None)
    (tmp_path / "folder").mkdir()
    code, printed = cli("evaluate", "run.json", "--output", "folder")
    assert code == 4 and json.loads(printed.out)["runs"]
    assert saved.read_text() == "the only copy of a scan"


def test_a_refused_command_leaves_no_folder_behind(cli, tmp_path):
    assert cli("scan", "missing", "--output", "new/deep/x.json")[0] == 2
    assert not (tmp_path / "new").exists()


@pytest.mark.skipif(os.name != "nt", reason="a colon is an ordinary character elsewhere")
def test_a_colon_in_the_output_name_is_refused_on_windows(cli, sample_repo, tmp_path):
    code, printed = cli("scan", sample_repo, "--output", "scan-10:30.json")
    assert code == 2 and "colon" in printed.err
    assert not (tmp_path / "scan-10").exists()


def test_a_folder_without_access_is_explained(cli, sample_repo, monkeypatch):
    def denied(self, **_):
        raise PermissionError(13, "Permission denied")

    for method, command in (("is_dir", ("--output", "x.json")), ("exists", ())):
        with monkeypatch.context() as patch:
            patch.setattr(f"pathlib.Path.{method}", denied)
            code, printed = cli("scan", sample_repo, *command)
        assert code == 2 and "Permission denied" in printed.err.splitlines()[-1]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "cp1252"])
def test_an_env_file_from_any_windows_tool_is_read(cli, tmp_path, monkeypatch, encoding):
    (tmp_path / ".env").write_text("OPENAI_API_KEY=test-kéy\n", encoding=encoding)
    seen = []
    monkeypatch.setattr(
        "sentinel.cli.DeepAgentsRuntime",
        lambda model: seen.append(os.environ["OPENAI_API_KEY"]) or pytest.fail("stop here"),
    )
    monkeypatch.setitem(os.environ, "OPENAI_API_KEY", "")
    monkeypatch.delitem(os.environ, "OPENAI_API_KEY")
    get_settings.cache_clear()
    if encoding == "cp1252":
        code, printed = cli("scan", ".", "--model", "openai:test")
        assert code == 2 and "save it as UTF-8" in printed.err
        return
    with pytest.raises(pytest.fail.Exception):
        cli("scan", ".", "--model", "openai:test")
    assert seen == ["test-kéy"]


def test_a_wrong_setting_is_explained(cli, monkeypatch):
    monkeypatch.setenv("DEFAULT_SCAN_PROFILE", "quick")
    get_settings.cache_clear()
    try:
        code, printed = cli("scan", ".")
    finally:
        get_settings.cache_clear()
    assert code == 2
    assert "DEFAULT_SCAN_PROFILE is wrong" in printed.err.splitlines()[-1]


def test_vertex_needs_no_key_and_other_library_errors_are_one_line(cli, monkeypatch):
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    assert "is not set" in model_problem("google_genai:gemini-2.5-flash")
    monkeypatch.setenv("GOOGLE_GENAI_USE_VERTEXAI", "true")
    assert model_problem("google_genai:gemini-2.5-flash") is None
    code, printed = cli("scan", ".", "--model", "OpenAI:gpt-5")
    assert code == 2 and "cannot use --model OpenAI:gpt-5" in printed.err.splitlines()[-1]

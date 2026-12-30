import base64

import pytest

from sentinel.github import PinnedGitHubArchiveAcquirer, PublicGitHubAcquirer, parse_github_url


def test_only_canonical_github_urls_are_accepted():
    assert parse_github_url("https://github.com/example/project") == ("example", "project")
    with pytest.raises(ValueError):
        parse_github_url("https://evil.example/example/project")
    with pytest.raises(ValueError):
        parse_github_url("file:///etc/passwd")


@pytest.mark.parametrize("address", ["../..", "a/..", "../b", "a/.", "a/...git"])
def test_an_address_cannot_name_a_parent_folder(address, tmp_path):
    with pytest.raises(ValueError, match="only canonical"):
        PinnedGitHubArchiveAcquirer(tmp_path / "x/y/cache").acquire(
            f"https://github.com/{address}", "a" * 40
        )
    assert not list(tmp_path.iterdir())


def test_a_file_name_cannot_leave_the_snapshot(tmp_path):
    from pathlib import PurePosixPath

    from sentinel.github import GitHubAcquisitionError, _SnapshotWriter

    writer = _SnapshotWriter(tmp_path / "snapshot")
    try:
        writer.write(PurePosixPath("a/../../out.txt"), b"x")
    except GitHubAcquisitionError as exc:
        assert "escapes" in str(exc)
    else:
        assert writer.unwritable, "Windows cannot store such a name"
    assert not (tmp_path / "out.txt").exists()


def test_tracking_query_and_fragment_are_dropped_but_host_stays_strict():
    assert parse_github_url("https://github.com/OWASP/crAPI?utm_source=chatgpt.com") == (
        "OWASP",
        "crAPI",
    )
    assert parse_github_url("https://github.com/OWASP/crAPI.git#readme") == ("OWASP", "crAPI")
    with pytest.raises(ValueError):
        parse_github_url("https://evil.example/?x=https://github.com/OWASP/crAPI")
    with pytest.raises(ValueError):
        parse_github_url("https://github.com.evil.example/OWASP/crAPI?utm_source=x")


def test_github_wrapped_base64_is_accepted(tmp_path, monkeypatch):
    content = b"hello\n"
    encoded = base64.b64encode(content).decode()
    wrapped = encoded[:4] + "\n" + encoded[4:]
    acquirer = PublicGitHubAcquirer(tmp_path)
    responses = {
        "/repos/example/project/commits/main": {
            "sha": "a" * 40,
            "commit": {"tree": {"sha": "b" * 40}},
        },
        f"/repos/example/project/git/trees/{'b' * 40}?recursive=1": {
            "tree": [
                {
                    "path": "README.md",
                    "mode": "100644",
                    "type": "blob",
                    "sha": "c" * 40,
                    "size": len(content),
                }
            ],
            "truncated": False,
        },
        f"/repos/example/project/git/blobs/{'c' * 40}": {
            "encoding": "base64",
            "content": wrapped,
        },
    }
    monkeypatch.setattr(acquirer, "_get", lambda path: responses[path])
    acquired = acquirer.acquire("https://github.com/example/project", "main")
    assert (acquired.local_root / "README.md").read_bytes() == content
    acquirer.client.close()


def test_archive_extraction_rejects_links_and_keeps_regular_files(tmp_path):
    import io
    import tarfile

    archive = tmp_path / "repo.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        regular = tarfile.TarInfo("repo-sha/src/app.py")
        payload = b"print('data only')\n"
        regular.size = len(payload)
        bundle.addfile(regular, io.BytesIO(payload))
        link = tarfile.TarInfo("repo-sha/escape")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../outside"
        bundle.addfile(link)
    destination = tmp_path / "snapshot"
    destination.mkdir()
    PinnedGitHubArchiveAcquirer(tmp_path)._extract(archive, destination)
    assert (destination / "src" / "app.py").read_bytes() == payload
    assert not (destination / "escape").exists()


def test_files_this_computer_cannot_store_are_reported(tmp_path):
    from pathlib import PurePosixPath

    from sentinel.github import _SnapshotWriter

    writer = _SnapshotWriter(tmp_path)
    for name, content in (("Views.py", b"1"), ("views.py", b"2"), ("a/ok.py", b"3")):
        writer.write(PurePosixPath(name), content)
    writer.write(PurePosixPath("docs/what?.md"), b"4")
    writer.write(PurePosixPath("src/aux.c"), b"5")
    assert (tmp_path / "Views.py").read_bytes() == b"1", "never silently replaced"
    notes = " | ".join(writer.omitted())
    if (tmp_path / "VIEWS.PY").exists():  # a file system that ignores case
        assert "differ only by case from another file, so not scanned: views.py" in notes
    if __import__("os").name == "nt":
        assert "cannot store, so not scanned: docs/what?.md, src/aux.c" in notes


def test_a_full_commit_id_needs_no_lookup(tmp_path, monkeypatch):
    monkeypatch.setattr("subprocess.run", lambda *a, **k: pytest.fail("no lookup expected"))
    acquirer = PinnedGitHubArchiveAcquirer(tmp_path)
    assert acquirer._resolve_commit("o", "r", "a" * 40) == "a" * 40

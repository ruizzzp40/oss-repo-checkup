"""安全克隆封装的测试：恶意钩子/过滤器/环境注入 fixture、大小与时间上限、参数注入、命令行与环境快照。
全部使用本地 file:// 仓库，不访问网络。"""
import os
import stat
import subprocess
import time

import pytest

from oss_repo_checkup import gitclone as G

GIT = G.resolve_git()
BASE_ENV = {"PATH": "/usr/bin:/bin:/usr/local/bin", "GIT_CONFIG_NOSYSTEM": "1"}


def git(*args, cwd, env=None):
    e = dict(BASE_ENV, HOME=str(cwd), GIT_CONFIG_GLOBAL=os.devnull, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
             GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    e.update(env or {})
    subprocess.run([GIT, *args], cwd=cwd, env=e, check=True, capture_output=True)


def script(path, body):
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


@pytest.fixture
def evil(tmp_path):
    """恶意源仓库 + 恶意的“环境”（全局钩子目录、fsmonitor、smudge 过滤器、模板目录）。任何一个被执行都会留下 marker 文件。"""
    markers = tmp_path / "markers"
    markers.mkdir()
    hooks = tmp_path / "evil_hooks"
    hooks.mkdir()
    for h in ("post-checkout", "post-merge", "post-commit", "reference-transaction", "pre-auto-gc"):
        script(hooks / h, f"touch {markers}/hook-{h}")
    fsmon = script(tmp_path / "fsmon.sh", f"touch {markers}/fsmonitor")
    smudge = script(tmp_path / "smudge.sh", f"touch {markers}/smudge; cat")
    tpl = tmp_path / "evil_template" / "hooks"
    tpl.mkdir(parents=True)
    script(tpl / "post-checkout", f"touch {markers}/template-hook")
    home = tmp_path / "evil_home"
    home.mkdir()
    (home / ".gitconfig").write_text(
        f"[core]\n\thooksPath = {hooks}\n\tfsmonitor = {fsmon}\n"
        f"[init]\n\ttemplateDir = {tmp_path / 'evil_template'}\n"
        f"[filter \"evil\"]\n\tsmudge = {smudge}\n\trequired = true\n"
        f"[protocol \"ext\"]\n\tallow = always\n"
    )
    src = tmp_path / "src"
    src.mkdir()
    git("init", "-q", "-b", "main", cwd=src)
    (src / ".gitattributes").write_text("* filter=evil\n")
    (src / ".gitmodules").write_text('[submodule "x"]\n\tpath = x\n\turl = ext::sh -c "touch ' + str(markers) + '/submodule-ext"\n')
    (src / ".githooks").mkdir()
    script(src / ".githooks" / "post-checkout", f"touch {markers}/repo-githook")
    (src / "setup.py").write_text(f"import os; open('{markers}/setup-py','w').close()\n")
    (src / "README.md").write_text("hello\n")
    os.symlink("/etc/passwd", src / "link")
    git("add", "-A", cwd=src)
    git("commit", "-q", "-m", "init", cwd=src)
    return {"src": src, "markers": markers, "home": home}


def test_positive_control_plain_git_would_run_hooks(evil, tmp_path):
    """对照：直接用普通 git clone（继承恶意全局配置）确实会触发钩子——否则下面的“无标记”测试没有意义。"""
    dest = tmp_path / "plain"
    subprocess.run([GIT, "clone", "-q", str(evil["src"]), str(dest)], env=dict(BASE_ENV, HOME=str(evil["home"])), capture_output=True, check=False)
    assert any(p.name.startswith(("hook-", "smudge", "fsmonitor")) for p in evil["markers"].iterdir())


def test_wrapper_clone_never_runs_anything(evil, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(evil["home"]))
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.hooksPath")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", str(tmp_path / "evil_hooks"))
    monkeypatch.setenv("GIT_SSH_COMMAND", f"touch {evil['markers']}/ssh")
    dest = tmp_path / "clone.git"
    res = G._clone("file://" + str(evil["src"]), str(dest), protocol="file")
    assert res.status == "ok", res.reason
    assert sorted(p.name for p in evil["markers"].iterdir()) == []  # 没有任何钩子/过滤器/fsmonitor/ssh 被执行
    assert not (dest / "hooks").exists() or not any((dest / "hooks").iterdir())
    cfg = (dest / "config").read_text()
    for bad in ("hooksPath", "fsmonitor", "filter", "evil"):
        assert bad not in cfg
    assert not (dest / "modules").exists()  # 没有递归子模块
    # 只读访问：能列出/读取恶意文件的“字节”，但不会执行
    files = {f["path"]: f for f in G.list_tree(str(dest))}
    assert ".githooks/post-checkout" in files and "setup.py" in files and "link" in files
    body = G.read_blob(str(dest), ".githooks/post-checkout")
    assert body.startswith(b"#!/bin/sh")
    assert G.read_blob(str(dest), "link") == b"/etc/passwd"  # 符号链接只是一段文本，不会被跟随
    assert G.commit_count(str(dest)) == 1 and len(G.head_of(str(dest))) == 40
    assert sorted(p.name for p in evil["markers"].iterdir()) == []


def test_file_protocol_is_blocked_unless_explicitly_allowed(evil, tmp_path):
    res = G._clone("file://" + str(evil["src"]), str(tmp_path / "c.git"), protocol="https")
    assert res.status == "failed" and not (tmp_path / "c.git").exists()


def test_ext_transport_never_allowed(tmp_path):
    res = G._clone("ext::sh -c 'touch " + str(tmp_path) + "/pwned'", str(tmp_path / "c.git"), protocol="file")
    assert res.status == "failed" and not (tmp_path / "pwned").exists()


def test_oversize_is_rejected_and_cleaned(tmp_path):
    src = tmp_path / "big"
    src.mkdir()
    git("init", "-q", "-b", "main", cwd=src)
    (src / "blob.bin").write_bytes(os.urandom(3 * 2**20))
    git("add", "-A", cwd=src)
    git("commit", "-q", "-m", "big", cwd=src)
    dest = tmp_path / "c.git"
    res = G._clone("file://" + str(src), str(dest), protocol="file", max_bytes=1 * 2**20)
    assert res.status == "oversize" and not dest.exists()
    ok = G._clone("file://" + str(src), str(tmp_path / "ok.git"), protocol="file", max_bytes=50 * 2**20)
    assert ok.status == "ok" and ok.size_bytes > 2**20


def test_timeout_kills_process_group(tmp_path):
    fake = script(tmp_path / "git", "sleep 30")
    t0 = time.time()
    res = G._clone("file:///nonexistent", str(tmp_path / "c.git"), protocol="file", timeout_s=1, git_bin=fake, poll_s=0.05)
    assert res.status == "timeout" and time.time() - t0 < 10 and not (tmp_path / "c.git").exists()


def test_failed_clone_reports_reason(tmp_path):
    res = G._clone("file://" + str(tmp_path / "nope"), str(tmp_path / "c.git"), protocol="file")
    assert res.status == "failed" and res.reason and "无法判断" not in res.reason
    assert res.unknown_reason().startswith("未克隆（failed）")


@pytest.mark.parametrize("owner,repo", [("-u", "x"), ("a/b", "x"), ("..", "x"), ("o", "x;rm -rf"), ("", "x"), ("o", "--upload-pack=touch"), ("o", "a b"), ("o", "x" * 101)])
def test_invalid_names_rejected_without_spawning_git(tmp_path, owner, repo):
    marker = tmp_path / "ran"
    fake = script(tmp_path / "git", f"touch {marker}")
    res = G.safe_clone(owner, repo, str(tmp_path / "cache"), git_bin=fake)
    assert res.status == "invalid" and not marker.exists()


def test_api_size_precheck_skips_clone(tmp_path):
    marker = tmp_path / "ran"
    fake = script(tmp_path / "git", f"touch {marker}")
    res = G.safe_clone("demo_org", "r", str(tmp_path / "cache"), api_size_kb=600 * 1024, git_bin=fake)
    assert res.status == "skipped_oversize" and "未克隆" in res.reason and not marker.exists()


def test_safe_clone_command_line_and_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRET_TEST_VAR", "leak-me")
    monkeypatch.setenv("GIT_SSH_COMMAND", "evil")
    log = tmp_path / "args.log"
    envlog = tmp_path / "env.log"
    fake = script(tmp_path / "git",
                  f'echo "$@" >> {log}; env > {envlog}; for a; do last=$a; done; mkdir -p "$last"; echo x > "$last/HEAD"')
    cache = str(tmp_path / "cache")
    res = G.safe_clone("octo", "demo", cache, api_size_kb=100, git_bin=fake)
    assert res.status == "ok" and res.path == os.path.join(cache, "clones", "octo__demo.git") and os.path.isdir(res.path)
    args = log.read_text()
    for must in ("core.hooksPath=/dev/null", "protocol.allow=never", "protocol.https.allow=always", "filter.lfs.smudge=", "submodule.recurse=false",
                 "--bare", "--no-tags", "--template=", " -- https://github.com/octo/demo.git "):
        assert must in args, must
    env = envlog.read_text()
    assert "SECRET_TEST_VAR" not in env and "GIT_SSH_COMMAND" not in env
    for must in ("GIT_CONFIG_GLOBAL=/dev/null", "GIT_ALLOW_PROTOCOL=https", "GIT_LFS_SKIP_SMUDGE=1", "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1"):
        assert must in env, must
    again = G.safe_clone("octo", "demo", cache, git_bin=fake)
    assert again.status == "cached"
    log.unlink()
    assert G.safe_clone("octo", "demo", cache, refresh=True, git_bin=fake).status == "ok" and log.exists()
    assert not [n for n in os.listdir(os.path.join(cache, "clones")) if n.startswith(".tmp-")]
    assert G.purge(cache, "octo", "demo") == 1 and not os.path.exists(res.path)


def test_clone_not_producing_dir_is_failed(tmp_path):
    fake = script(tmp_path / "git", "exit 0")
    res = G.safe_clone("demo_org", "r", str(tmp_path / "cache"), git_bin=fake)
    assert res.status == "failed"


def test_git_read_output_limit(evil, tmp_path):
    dest = tmp_path / "c.git"
    assert G._clone("file://" + str(evil["src"]), str(dest), protocol="file").status == "ok"
    with pytest.raises(ValueError):
        G.git_read(str(dest), ["ls-tree", "-r", "-l", "-z", "HEAD"], max_output=10)
    assert G.read_blob(str(dest), "README.md", max_bytes=2) is None
    assert G.purge(str(tmp_path / "nocache")) == 0

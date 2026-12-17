"""生成 tests/fixtures/github/*：与 GitHub 原始响应同形状的**合成**数据，并故意带上假的个人信息（pii-*），
用来验证脱敏函数确实把它们丢掉。全部是虚构的（.invalid 域名、pii-* 账号），不含任何真实用户/项目数据。
运行：python tests/fixtures/_generate.py（输出稳定，可重复生成）"""
import json
import os

OUT = os.path.join(os.path.dirname(__file__), "github")
os.makedirs(OUT, exist_ok=True)
OWNER, REPO = "acme-labs", "zeta-lib"
DESC = "Zeta library for parsing widgets quickly"
README = "\n".join(f"Zeta library paragraph {i}: parse widgets quickly with zero dependencies and a tiny API surface." for i in range(12))


def dump(name, obj):
    p = os.path.join(OUT, name)
    with open(p, "w", encoding="utf-8") as f:
        if isinstance(obj, str):
            f.write(obj)
        else:
            json.dump(obj, f, ensure_ascii=False, indent=1, sort_keys=True)
            f.write("\n")


def owner(login, uid, typ="User"):
    return {"login": login, "id": uid, "type": typ, "node_id": "N" + str(uid), "avatar_url": f"https://avatars.example.invalid/u/{uid}",
            "html_url": f"https://example.invalid/{login}", "email": f"{login}@example.invalid"}


weeks = []
start = 1736035200  # 2025-01-05 周日
for i in range(20):
    days = [5, 6, 7, 5, 6, 7, 5]
    if i == 10:
        days[2] = 400
    weeks.append({"week": start + i * 7 * 86400, "total": sum(days), "days": days})
TOTAL = sum(w["total"] for w in weeks)
dump("history_weeks.json", weeks)

repo = {"id": 424242, "node_id": "R424242", "name": REPO, "full_name": f"{OWNER}/{REPO}", "private": False, "owner": owner(OWNER, 777, "Organization"),
        "html_url": f"https://example.invalid/{OWNER}/{REPO}", "description": DESC, "fork": False, "created_at": "2025-01-07T00:00:00Z",
        "updated_at": "2026-12-01T00:00:00Z", "pushed_at": "2026-12-01T00:00:00Z", "homepage": f"https://{REPO}.example.invalid", "size": 2048,
        "stargazers_count": TOTAL, "watchers_count": TOTAL, "language": "Python", "forks_count": 6, "archived": False, "disabled": False,
        "open_issues_count": 4, "license": {"key": "mit", "name": "MIT License", "spdx_id": "MIT"}, "topics": ["widgets", "parser"],
        "has_issues": True, "default_branch": "main", "subscribers_count": 9, "network_count": 6,
        "temp_clone_token": None, "organization": owner(OWNER, 777, "Organization")}
dump("repo.json", repo)
forks = []
for i in range(6):
    forks.append({"id": 900 + i, "name": REPO, "full_name": f"pii-forker{i}/{REPO}", "owner": owner(f"pii-forker{i}", 500 + i), "fork": True,
                  "created_at": f"2025-02-0{i + 1}T00:00:00Z", "pushed_at": f"2025-02-0{i + 1}T00:00:00Z", "size": 10 + i, "stargazers_count": 0,
                  "html_url": f"https://example.invalid/pii-forker{i}/{REPO}"})
dump("forks.json", forks)
dump("user.json", {"login": "pii-alice", "id": 1, "node_id": "U1", "avatar_url": "https://avatars.example.invalid/u/1", "type": "User", "name": "PII Alice Smith",
                   "company": "PIICorp", "blog": "https://pii-alice.example.invalid", "location": "PIIville", "email": "pii-alice@example.invalid",
                   "bio": "PII bio text", "twitter_username": "pii_alice_tw", "public_repos": 3, "public_gists": 0, "followers": 2, "following": 1,
                   "created_at": "2020-01-01T00:00:00Z"})
dump("stargazers_ok.json", [{"starred_at": f"2025-01-{i + 8:02d}T00:00:00Z", "user": owner(f"pii-star{i}", 100 + i)} for i in range(3)])
cands = []
for cid, (nm, d, own, created) in enumerate([("zeta-lib-pro", DESC, "pii-squatter", "2026-06-01T00:00:00Z"), (REPO, DESC, "pii-copycat", "2026-07-01T00:00:00Z"),
                                              ("unrelated-thing", "something else entirely", "pii-other", "2025-05-01T00:00:00Z")]):
    cands.append({"id": 1001 + cid, "name": nm, "full_name": f"{own}/{nm}", "description": d, "owner": owner(own, 2001 + cid), "fork": False,
                  "stargazers_count": 3 + cid, "forks_count": 0, "created_at": created, "pushed_at": created, "size": 100})
dump("search_repos.json", {"total_count": 3, "incomplete_results": False, "items": cands})
dump("search_top.json", {"total_count": 3, "items": [{"id": 5000 + i, "name": f"big{i}", "description": "d", "owner": owner(f"pii-big{i}", 6000 + i, "Organization"), "fork": False,
                                                       "stargazers_count": 20000 + i, "forks_count": 4000 + i, "created_at": "2015-01-01T00:00:00Z",
                                                       "pushed_at": "2026-01-01T00:00:00Z", "size": 1} for i in range(3)]})
dump("search_count.json", {"total_count": 4, "incomplete_results": False, "items": []})
dump("readme_target.md", README)
dump("readme_clone.md", README.replace("tiny API surface", "tiny API surface!"))
dump("readme_other.md", "Completely unrelated text about gardening and tomatoes. " * 8)
dump("releases_target.json", [{"tag_name": "v1.0.0", "published_at": "2026-11-01T00:00:00Z", "prerelease": False, "draft": False, "author": owner("pii-maint", 31),
                              "assets": [{"name": "zeta-lib-1.0.0.tar.gz", "size": 10, "download_count": 5, "uploader": owner("pii-maint", 31)}]}])
dump("releases_squatter.json", [{"tag_name": "v1", "published_at": "2026-06-02T00:00:00Z", "prerelease": False, "draft": False, "author": owner("pii-squatter", 2001),
                                 "assets": [{"name": "setup.exe", "size": 999, "download_count": 9, "uploader": owner("pii-squatter", 2001)}]}])
dump("contents_squatter.json", [{"name": "README.md", "type": "file", "size": 10, "sha": "a"}, {"name": "installer.exe", "type": "file", "size": 99, "sha": "b"}])
dump("participation.json", {"all": [3, 0, 5, 2] * 13, "owner": [1] * 52})
issues = []
for i in range(30):
    issues.append({"number": i + 1, "state": "closed" if i % 3 else "open", "created_at": f"2026-11-{(i % 28) + 1:02d}T00:00:00Z",
                   "closed_at": None if i % 3 == 0 else f"2026-11-{(i % 28) + 1:02d}T12:00:00Z", "comments": i % 2, "author_association": "NONE",
                   "user": owner(f"pii-issuer{i}", 7000 + i), "title": f"PII title {i}", "body": "PII body", **({"pull_request": {}} if i % 10 == 9 else {})})
dump("issues.json", issues)
dump("pulls.json", [{"number": i, "state": "closed", "created_at": "2026-11-01T00:00:00Z", "closed_at": "2026-11-02T00:00:00Z",
                     "merged_at": "2026-11-02T00:00:00Z" if i % 2 else None, "author_association": "MEMBER", "user": owner(f"pii-pr{i}", 8000 + i)} for i in range(10)])
dump("scorecard.json", {"score": 6.1, "date": "2026-12-01", "repo": {"name": f"github.com/{OWNER}/{REPO}"},
                        "checks": [{"name": "Maintained", "score": 10, "reason": "x"}, {"name": "Code-Review", "score": 2, "reason": "y"}]})
dump("depsdev_project.json", {"projectKey": {"id": f"github.com/{OWNER}/{REPO}"}, "starsCount": TOTAL, "forksCount": 6, "openIssuesCount": 4, "license": "MIT"})
dump("rate_limit_exhausted.json", {"message": "API rate limit exceeded", "documentation_url": "https://docs.github.com/rest/overview/rate-limits-for-the-rest-api"})
print("ok", TOTAL)

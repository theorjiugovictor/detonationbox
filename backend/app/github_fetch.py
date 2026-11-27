"""
Safe public GitHub repository and pull-request fetcher.
Runs on the orchestrator side (outside the air-gapped sandbox) to pull
dependency manifests and key source files into memory, which are then
passed into the network-isolated detonation container.
"""

import re
from typing import Any

import httpx

PRIORITY_MANIFESTS = {
    "requirements.txt",
    "pyproject.toml",
    "setup.py",
    "package.json",
    "poetry.lock",
    "pipfile",
}

MAX_FILES = 8
MAX_FILE_BYTES = 18_000


def parse_github_target(url_or_slug: str) -> tuple[str, str, int | None]:
    raw = url_or_slug.strip().rstrip("/")
    pr_match = re.search(
        r"(?:https?://github\.com/)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/(\d+)",
        raw,
    )
    if pr_match:
        return pr_match.group(1), pr_match.group(2), int(pr_match.group(3))

    repo_match = re.search(
        r"(?:https?://github\.com/)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/.*)?$",
        raw,
    )
    if repo_match:
        return repo_match.group(1), repo_match.group(2), None

    raise ValueError(
        "Invalid GitHub URL. Use https://github.com/owner/repo or https://github.com/owner/repo/pull/123"
    )


async def fetch_github_target(url_or_slug: str) -> tuple[str, str, dict[str, str]]:
    owner, repo, pr_num = parse_github_target(url_or_slug)
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "DetonationBox-Runtime/1.0",
    }

    files: dict[str, str] = {}
    manifest_chunks: list[str] = []

    async with httpx.AsyncClient(timeout=15.0, headers=headers, follow_redirects=True) as client:
        if pr_num is not None:
            title = f"GitHub PR: {owner}/{repo}#{pr_num}"
            pr_resp = await client.get(
                f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_num}/files"
            )
            if pr_resp.status_code != 200:
                raise RuntimeError(
                    f"GitHub API returned {pr_resp.status_code} for {owner}/{repo}#{pr_num}"
                )
            pr_files: list[dict[str, Any]] = pr_resp.json()
            for item in pr_files[:MAX_FILES]:
                fname = item.get("filename", "")
                raw_url = item.get("raw_url")
                if not fname or not raw_url:
                    continue
                if fname.endswith((".py", ".js", ".ts", ".sh", ".json", ".txt", ".toml", ".yml", ".yaml")):
                    r = await client.get(raw_url)
                    if r.status_code == 200:
                        text = r.text[:MAX_FILE_BYTES]
                        files[fname] = text
                        if fname.lower().split("/")[-1] in PRIORITY_MANIFESTS:
                            manifest_chunks.append(f"# {fname}\n{text}")
        else:
            title = f"GitHub Repo: {owner}/{repo}"
            repo_resp = await client.get(f"https://api.github.com/repos/{owner}/{repo}")
            if repo_resp.status_code != 200:
                raise RuntimeError(
                    f"GitHub API returned {repo_resp.status_code} for {owner}/{repo}"
                )
            repo_meta = repo_resp.json()
            default_branch = repo_meta.get("default_branch", "main")

            contents_resp = await client.get(
                f"https://api.github.com/repos/{owner}/{repo}/contents?ref={default_branch}"
            )
            if contents_resp.status_code != 200:
                raise RuntimeError(
                    f"Could not list repository root for {owner}/{repo}"
                )
            entries: list[dict[str, Any]] = contents_resp.json()

            # 1) Fetch priority dependency manifests first
            candidates: list[dict[str, Any]] = []
            for e in entries:
                if e.get("type") != "file":
                    continue
                name_low = e.get("name", "").lower()
                if name_low in PRIORITY_MANIFESTS:
                    candidates.insert(0, e)
                elif name_low.endswith((".py", ".js", ".mjs", ".ts", ".tsx", ".sh")):
                    candidates.append(e)

            for entry in candidates[:MAX_FILES]:
                dl_url = entry.get("download_url")
                fname = entry.get("name")
                if not dl_url or not fname:
                    continue
                r = await client.get(dl_url)
                if r.status_code == 200:
                    text = r.text[:MAX_FILE_BYTES]
                    files[fname] = text
                    if fname.lower() in PRIORITY_MANIFESTS:
                        manifest_chunks.append(f"# {fname}\n{text}")

            # 2) Inspect one level into common source directories (Python, JS/TS, scripts)
            if len(files) < MAX_FILES:
                for e in entries:
                    if len(files) >= MAX_FILES:
                        break
                    if e.get("type") == "dir" and e.get("name") in (
                        "src",
                        "app",
                        "lib",
                        "scripts",
                        "examples",
                        repo.replace("-", "_"),
                    ):
                        sub = await client.get(e["url"])
                        if sub.status_code == 200:
                            for se in sub.json():
                                if len(files) >= MAX_FILES:
                                    break
                                sname = se.get("name", "")
                                if (
                                    se.get("type") == "file"
                                    and sname.endswith((".py", ".js", ".mjs", ".ts", ".tsx", ".sh"))
                                    and se.get("download_url")
                                ):
                                    r = await client.get(se["download_url"])
                                    if r.status_code == 200:
                                        rel = f"{e['name']}/{sname}"
                                        files[rel] = r.text[:MAX_FILE_BYTES]
                                elif se.get("type") == "dir" and se.get("url"):
                                    # Support src/<pkg>/ layouts (e.g. pallets/click -> src/click/*.py)
                                    sub2 = await client.get(se["url"])
                                    if sub2.status_code == 200:
                                        for se2 in sub2.json():
                                            if len(files) >= MAX_FILES:
                                                break
                                            sname2 = se2.get("name", "")
                                            if (
                                                se2.get("type") == "file"
                                                and sname2.endswith((".py", ".js", ".mjs", ".ts", ".tsx", ".sh"))
                                                and se2.get("download_url")
                                            ):
                                                r2 = await client.get(se2["download_url"])
                                                if r2.status_code == 200:
                                                    rel2 = f"{e['name']}/{sname}/{sname2}"
                                                    files[rel2] = r2.text[:MAX_FILE_BYTES]

    if not files:
        raise RuntimeError(
            f"No inspectable manifests or scripts found in {owner}/{repo}."
        )

    manifest = "\n\n".join(manifest_chunks) if manifest_chunks else "\n".join(sorted(files.keys()))
    return title, manifest, files


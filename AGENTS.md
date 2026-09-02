# Task Scope

- Work only inside this directory unless the user explicitly names another path.
- Treat `src/ima_qt_downloader.py` as the current product source and v3.6.0 as the baseline.
- Read `任务交接.md` before changing behavior, then consult `docs/更新日志.md` and `docs/技术更新记录.md` for history.
- Files under `archive/` and `references/` are read-only evidence, not implementation sources.
- Never copy, print, commit, or package IMA cookies, `ima_auth.json`, download task state, captured traffic, user documents, or generated proxy private keys.
- Preserve IMA server-side access and export checks. This project only operates on content available to the user's signed-in account.
- After code changes, run the five built-in smoke tests. Before a release, also perform a real download regression against the explicitly selected knowledge base.
- Every released version must update both `docs/更新日志.md` and `docs/技术更新记录.md`.


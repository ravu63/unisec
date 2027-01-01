# GitHub

`action.yml` checks the source code and the cloud files of a repository. The README shows the workflow to copy.

## What it reports

| Event | In the pull request | Security tab | Check fails |
|---|---|---|---|
| Pull request | What is new since the branch left its base | Everything; GitHub shows what is new | At `fail-on` or worse |
| Pull request from a fork | The same | Not filled: a fork may not write there | At `fail-on` or worse |
| Push and others | - | Everything | Only if a check could not run |

The first ten new problems appear next to the changed lines, with one note for each outdated package. All are in the summary of the run.

**What counts as new**

- Moved lines and renamed files are not new. A second copy of an old problem is.
- A package that was upgraded but still has the same vulnerability is not new.
- Another password in the same line is new, and so is one that was added and removed again within the change: it stays in the
  history.
- What the base branch fixed in the meantime is not blamed on the pull request.

If a check fails on the earlier version, its findings are left out, the summary says that the result is not complete, and the
check fails.

## Settings

| Input | Default | Meaning |
|---|---|---|
| `fail-on` | `high` | `critical`, `high`, `medium`, `low` or `none` |
| `exclude` | nothing | Files to ignore, one pattern per line. `*` also matches `/` |
| `security-tab` | `true` | Needs `security-events: write`. Private repositories also need GitHub Code Security; without it, set `false` |
| `authorization` | the maintainers of the repository | Who allowed the scan |
| `base` | base of the pull request | Commit or branch to compare with |
| `path` | the workspace | Another directory with a Git repository |

Outputs: `new` (number of reported problems) and `sarif` (file with all of them).

`actions/checkout` needs `fetch-depth: 0`. Without the history there is nothing to compare with, and the check fails.

## Safety

- The code of a pull request is read, never executed or installed. The container has no extra rights, sees the repository
  read-only, and gets no secrets.
- Names of files and texts from the repository are escaped, so that they cannot give orders to GitHub Actions.
- The actions and images it downloads are fixed to exact copies.
- Use a commit instead of `main` in `uses:`, so that only versions you have looked at run in your pipeline.

## Limits

- The scanner is built from its Dockerfile at every run, which takes one to three minutes.
- Some external scanners obey settings and comments in the code they check, such as `nosemgrep` or a `.gitleaks.toml`. A pull
  request can use them to hide a finding from that scanner, but not from the checks of unisec itself.
- Only `code` and `cloud` checks run here. Websites, networks and AWS accounts are scanned from the dashboard or `unisec scan`.

The same without GitHub: `unisec check . --base main --fail-on high --authorization "Our own repository"`.

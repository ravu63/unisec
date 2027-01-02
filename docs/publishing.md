# Publishing

For the owner of the repository. Nothing is published until you push a version tag.

## Once

- [x] Repository settings, Advanced Security: turn on **Private vulnerability reporting**. `SECURITY.md` points to it.

## Each version

1. Raise the downloads that are old (below). Fixed copies do not get security updates by themselves.
2. Set the same version in `backend/pyproject.toml`, `backend/uv.lock`, `backend/unisec/api.py`, `UA` in
   `backend/unisec/scanners/web.py`, `frontend/package.json` and `frontend/package-lock.json`, and raise `UNISEC_VERSION` in `README.md` and `.env.example`, and
   `unisec@v…` in `README.md`.
3. Wait until all checks of that commit on `main` have passed.
4. Tag it: `git tag v0.3.0 && git push origin v0.3.0`. The workflow `images` builds both images and publishes them as
   `ghcr.io/<owner>/unisec-backend:0.3.0` and `unisec-web:0.3.0`. It refuses a tag that differs from the version in the code, and
   leaves images alone that exist already. If an upload fails, start it again under Actions, images, Run workflow, with the tag.
5. The first time only: check in the settings of each package that it is public.
6. Write the release notes on GitHub.

## What is in the images

The published images **do not contain Nmap**. [Its licence](https://nmap.org/npsl/) asks everyone who passes Nmap on together with a
program that runs it and reads its results to put that program under the same licence, and unisec is under MIT. Without Nmap, unisec
finds open ports itself but recognises fewer versions. `docker compose up --build` builds an image with Nmap for your own use.

They contain other people's programs under their own licences, some of them GPL or LGPL, such as Git and Semgrep. The Debian
packages and their sources are at [snapshot.debian.org](https://snapshot.debian.org/). Only processors of the type amd64 are
supported; on others, build the images yourself.

## Raising the downloads

Everything is fixed to an exact copy by its fingerprint:

| What | Where | New fingerprint |
|---|---|---|
| Images | both `Dockerfile`s, `docker-compose.yml` | `docker buildx imagetools inspect python:3.12-slim` shows it as `Digest` |
| Nuclei templates | `backend/Dockerfile` | `git ls-remote https://github.com/projectdiscovery/nuclei-templates v10.5.5` |
| Semgrep, Checkov | `backend/locks/` | the command below |
| GitHub actions | `.github/workflows/`, `action.yml` | `git ls-remote https://github.com/actions/checkout v7.0.1` (with `^{}` if listed) |
| Python and npm packages | `uv.lock`, `package-lock.json` | `uv lock --upgrade`, `npm update` |

```sh
echo semgrep==1.190.0 | uv pip compile - --generate-hashes --python-version 3.12 --universal --output-file backend/locks/semgrep.txt
```

Not fixed: the Debian packages in the image (Git, certificates, Nmap). They come signed from Debian in the version of that day.
`backend/tests/test_pins.py` fails when an entry has no fingerprint.

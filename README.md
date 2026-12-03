# aibom

**Find the AI models in a codebase, with proof.**

`aibom` scans a folder or a Git repository and lists every AI model the code names: `gpt-4o`,
`claude-sonnet-5-5`, `meta-llama/Llama-2-7b-hf`, the model inside a Bedrock ARN, and so on. Each one comes with the file and line
that proves it, whether that model has been retired or is about to be, and the license it is offered under. The
result is an **AI bill of materials (AI-BOM)** in the CycloneDX 1.6 standard, plus a report a person can read.

> **Status: alpha.** This version finds **models**, **AI packages** (SDKs, agent frameworks, vector databases) with their
> known vulnerabilities, the **MCP servers** a project's config files declare, **hardcoded AI provider API keys**, and
> **model weight files that can run code when loaded** (pickle-based files), read without ever loading them. See
> [What it does not do yet](#what-it-does-not-do-yet).

## Why aibom

- **Every finding has proof.** Each model is tied to a file and line, with a link to that exact line on GitHub,
  GitLab or Bitbucket.
- **Used or only mentioned?** Names that appear only in comments, tests, docs or example data are left out, and the
  report says why. Names that only appear in big lookup tables are reported apart from models the code really uses.
- **Retired and deprecated models.** `claude-3-5-sonnet-20240620` stopped working on 2025-10-28; the report says so,
  names the replacement and links to the provider's announcement. Dates come only from the providers' own pages.
- **License flags.** Llama, Gemma, Qwen, Stable Diffusion and other open models are flagged when their license sets
  conditions (for example, a monthly-user limit) or forbids commercial use, for your legal team to review.
- **Standard output.** A schema-validated CycloneDX 1.6 file that other SBOM tools can read.
- **Runs locally.** A scan of a folder on your machine does not use the network, and aibom uploads nothing unless you choose to connect it to KorelexOne and send a result (see [Optional: keep results in KorelexOne](#optional-keep-results-in-korelexone)). Outside a scan, `aibom --version` and the guided menu check once a day for a newer release (see [Updating](#updating)).
- **Measured accuracy.** On a blind test with five open-source apps it found 79% of the models named in their code,
  and 99% of what it reported was correct (measured on 10 Nov 2026). [How this was measured](benchmark/README.md).

## Quick start

You need **Python 3.9 or newer**. Install the newest release (see [Installation](#installation) for the details):

```bash
# Windows
py -m pip install --upgrade "https://github.com/korelex/aibom/releases/download/v0.6.1/aibom-0.6.1-py3-none-any.whl"

# macOS and Linux
python3 -m venv ~/aibom-tool
~/aibom-tool/bin/pip install --upgrade "https://github.com/korelex/aibom/releases/download/v0.6.1/aibom-0.6.1-py3-none-any.whl"
```

Then scan your own code, or any public repository by its link (a link needs **Git**):

```bash
aibom scan path/to/your/project
aibom scan https://github.com/simonw/llm
```

On Windows, if `aibom` is not recognised, use `py -m aibom_engine` with the same arguments. On macOS and Linux, run
`~/aibom-tool/bin/aibom`, or add `~/aibom-tool/bin` to your `PATH`.

A scan prints what it found, then where the results are. For the small demo app in this repository
(`tests/fixtures/review-app`):

```text
Scan finished in 0.96s: review-app

  6    models used directly in the code
  2    names left out (only in comments, messages, tests or docs)

The main ones:
  MODEL                        MADE BY    TYPE        WHERE (file:line)
  claude-3-5-sonnet-20240620   Anthropic  chat        src/agent.py:24
  gpt-4o                       OpenAI     chat        src/agent.py:16
  gpt-4o-mini                  OpenAI     chat        src/agent.py:11
  meta-llama/Llama-2-7b-hf     Meta       chat        src/hf.py:4
  ...

  6    AI packages (SDKs, agent frameworks, vector databases, MCP), 2 with known vulnerabilities (35 advisories)
       3 not checked for vulnerabilities: no exact installed version (a range, or no lockfile)

  1    model files (1 use pickle, 0 with a dangerous or hidden import, a Lambda layer or a misleading name)
  1    place turns trust_remote_code on

  2    MCP servers declared in the config files (2 local, 0 remote)

  12   risk flags: 3 high, 7 medium, 2 low; plus 3 info notes (the report shows each one; flags.json lists them)

Files in runs/review-app:
  report.html     the readable report: open it in a browser (aibom report runs/review-app)
  models.csv      the same list for a spreadsheet
  aibom.cdx.json  the standard AI-BOM file (valid CycloneDX 1.6)
```

Open the report with `aibom report runs/review-app`. It starts with the verdict and the serious risks, each with its
file, line and fix:

```text
Report only: 3 high risks found

| Severity | Problem                                                              | Where                 | How to fix                       |
| HIGH     | The server is given access to a very broad part of the file system. | .cursor/mcp.json:3    | Give it only the folders it needs. |
| HIGH     | The server is started through a shell string ... downloads and runs something. | .cursor/mcp.json:7 | Run a named program instead. |
| HIGH     | This model is retired: calls to it fail.                            | src/agent.py:24       | Move to claude-sonnet-5-5.       |

Also found, not blocking: 9 other risks, 35 known vulnerabilities in 2 packages, 3 packages not checked.
```

## Installation

aibom is installed from its [GitHub releases](https://github.com/korelex/aibom/releases); it is not on PyPI yet. Each
release lists the SHA-256 checksums of its files in `SHA256SUMS`. Use the newest version shown on the releases page.

**Windows (Command Prompt or PowerShell)**

```powershell
py -m pip install --upgrade "https://github.com/korelex/aibom/releases/download/v0.6.1/aibom-0.6.1-py3-none-any.whl"
py -m aibom_engine --version
```

If `py` is not recognised, install Python from python.org and tick "Add python.exe to PATH", or use `python` instead.

**macOS and Linux (Terminal)**

macOS and many Linux systems refuse `pip install` outside a virtual environment, so aibom gets its own folder:

```bash
python3 -m venv ~/aibom-tool
~/aibom-tool/bin/pip install --upgrade "https://github.com/korelex/aibom/releases/download/v0.6.1/aibom-0.6.1-py3-none-any.whl"
~/aibom-tool/bin/aibom --version
```

On Debian and Ubuntu, if `python3 -m venv` fails, install the venv module first: `sudo apt install python3-venv`.

**From a clone** (to contribute, or to try the demo app):

```bash
git clone https://github.com/korelex/aibom.git
cd aibom
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install .
aibom scan tests/fixtures/review-app
```

If PowerShell refuses to run `Activate.ps1` ("running scripts is disabled on this system"), you can skip activation
and run the command from the environment directly: `.venv\Scripts\aibom.exe scan .`

**If `aibom` is not recognised**, the folder pip put it in is not on your `PATH`. `python -m aibom_engine` (or
`py -m aibom_engine` on Windows) works everywhere and takes the same arguments.

**aibom inside your project folder is fine.** When you scan the project, aibom leaves out its own folder, any Python
environment (a folder with `pyvenv.cfg`, whatever its name, or a conda environment) and its own earlier results, and
says so in one line: they are tools, not your product. Scanning aibom's own folder is refused with the command to scan
your project instead, and the guided menu started from aibom's folder offers the folder above it.

## Updating

aibom never updates itself. When you run `aibom --version` or open the guided menu in a terminal, it asks GitHub once a
day for the newest [release](https://github.com/korelex/aibom/releases). If yours is older, it shows the new version and
the command to install it:

```bash
python -m pip install --upgrade https://github.com/korelex/aibom/releases/download/vX.Y.Z/aibom-X.Y.Z-py3-none-any.whl
```

If you installed from a clone, you can also run `git pull` in that folder, then `python -m pip install .`

**The model and vulnerability data come with each release.** `aibom --version` shows the date of each, and a newer
release brings newer data. Between releases the data does not change on your computer.

The check reads one public address on `api.github.com` and sends nothing about you or your code (GitHub sees your IP
address and your aibom version, as with any web request). It never runs during a scan, in CI or in a script, and
`AIBOM_NO_UPDATE_CHECK=1` turns it off. Each release lists SHA-256 checksums of its files in `SHA256SUMS`.

## Usage

| Command | What it does |
| --- | --- |
| `aibom` | In a terminal: open a guided menu (see below). Anywhere else, print the help |
| `aibom scan SOURCE` | Scan a folder, or a repository link, and write the results |
| `aibom report RUN` | Open the HTML report of a finished scan in your browser |
| `aibom report RUN --pdf` | Write the report as a PDF (`report.pdf` in the scan folder, or `--output FILE`). It uses Chrome, Edge or Chromium if one is installed; if not, open `report.html` and use Print, Save as PDF |
| `aibom show RUN` | Print the models of a finished scan (`--all` for every model, `--left-out` for names left out) |
| `aibom explain RUN MODEL` | Show why a model is in the result, every place it appears and how sure aibom is |
| `aibom packages RUN` | List the AI packages of a finished scan with their evidence level and known vulnerabilities (`--all` adds those only in a lockfile) |
| `aibom packages RUN PACKAGE` | Look closer at one package: where it is used, and each advisory with the version that fixes it |
| `aibom vulns RUN` | The known vulnerabilities of a finished scan, worst first, with a fix plan (`--severity high` for high and worse, `--called` for packages your code calls, `--all` adds those only in a lockfile) |
| `aibom sarif RUN` | Write the risk flags of a finished scan as SARIF for GitHub code scanning (`--prefix DIR` when the scanned folder is not the repository root) |
| `aibom rebuild RUN` | Re-create the reports of a finished scan without scanning again |
| `aibom --version` | The version, the dates of the model data and the vulnerability data, and the version code (the exact build, which KorelexOne and support use) |

`SOURCE` can be:

- a folder: `aibom scan .`
- a repository link: `aibom scan https://github.com/owner/repo` (GitHub, GitLab and Bitbucket; shallow clone, no
  password prompts, the copy is deleted after the scan unless you pass `--keep`)
- a short GitHub name: `aibom scan owner/repo`
- one branch or folder of a repository: `aibom scan https://github.com/owner/repo/tree/main/some/folder`

`RUN` is the folder a scan wrote to. By default that is `runs/<name of the app>` in the current directory; choose
another with `--out`.

Useful options for `scan`:

| Option | Default | Meaning |
| --- | --- | --- |
| `--out DIR` | `runs/<app>` | where to write the results |
| `--open` | off | open the report in your browser when the scan is done |
| `--max-seconds N` | 600 | stop reading files after N seconds; a report that hit the limit says so at the top. Most scans take seconds; a large repository freshly downloaded on Windows can take minutes, because the antivirus checks each new file the first time it is read |
| `--keep` | off | keep the downloaded copy of a repository |
| `--quiet` | off | print only the summary, not the progress lines |
| `--fail-on SEVERITY` | off | exit with code 3 when the scan has a risk flag at `info`, `low`, `medium` or `high` or worse, so a build can stop on it. The results are still written. With no such flag, a scan that did not finish (time limit, a check that failed, an MCP config or other needed file that could not be read) exits with 4. A scan that cannot run exits with 2 |

Run `aibom <command> --help` for every option.

**In GitHub Actions**, aibom is an action: `uses: korelex/aibom@<commit-sha>` with `fail-on: high` fails a pull request
on a high risk flag and shows each finding on its line. With `fail-on` empty it only reports. GitHub's own code
scanning check turns red only for real security problems (keys, risky MCP settings, risky model files, remote code);
a model's lifecycle and licence show as warnings. See [the setup](docs/running-in-your-infra.md#github-actions).

To run aibom on your own servers, in CI, or without internet, see [Running aibom in your own infrastructure](docs/running-in-your-infra.md).

### The guided menu

Type `aibom` with nothing after it, in a terminal, and a menu opens:

```text
? What do you want to do?  (arrow keys to move, Enter to choose, Esc to go back)
 » Scan a folder or a GitHub link
   Look at a scan I already made (2 found)
   Quit
```

It asks what to scan (press Enter for the current folder), runs the scan, and then lets you open the report, list the
models and the AI packages, ask why a model is in the result, look closer at one package, and see the names that were
left out. Every step prints the command that does the same thing without the menu, so the menu is also a way to learn
the commands:

```text
  Same thing without the menu:  aibom packages runs/review-app langchain-community
```

Keys: arrows move, Enter chooses, **Esc goes back** one step (at the first menu it quits), and Ctrl-C stops. Ctrl-C
during a scan stops the scan and returns to the menu; at a question it ends aibom, with exit code `130` like the other
commands. In a long list, type to filter.

The menu opens only when both input and output are a terminal. In a script, a pipe or CI, `aibom` with no arguments
prints the help and exits with `0`, so nothing can wait for a key press. If the menu does not open in your shell and you
get the help instead, that shell is not presenting itself as a terminal; use PowerShell, Windows Terminal or cmd on
Windows, or run the commands directly.

### What you see in a terminal

In a terminal, a scan shows one line per stage as it finishes (with the time it took and what it found), then a summary:
the models, the AI packages and how many are called by your code, and the known vulnerabilities by severity (critical,
high, medium, low), worst first. `aibom vulns RUN` lists them all: each with its advisory (a link in terminals that
support links), the package and version, whether your code **calls** the package, **imports** it or only **declares** it,
and the version that fixes it. It ends with a **fix plan**: for each package the lowest version that its advisories say fixes
everything, checked again against the advisory data, with a warning when the upgrade is a major or `0.x` jump that could
break your code. A vulnerability here means this exact version is in an advisory; it does not mean your app is exploitable.

Colour and boxes are drawn only when the output is a terminal. In a pipe, in CI, with `--plain`, or with `NO_COLOR` set,
aibom prints the same plain text it always did, so scripts and saved logs never contain escape codes. The HTML and Markdown
reports use the same severity order and fix plan; the HTML report adds the severity colours (the word is always written too).

**Exit codes:** `0` the scan finished, `2` it could not run (for example a wrong path or link; the message says
why), `130` stopped with Ctrl-C.

## Output

Each scan writes these files to its `RUN` folder:

| File | What it is |
| --- | --- |
| `aibom.cdx.json` | The AI-BOM: CycloneDX 1.6, validated against the official schema. Each model is a `machine-learning-model` component with its evidence (file and line), its evidence level, confidence and reachability, and properties for lifecycle, pinning and license. Each AI package is a `library` (or `framework`) component with a purl, the lines that prove its use and its evidence level; known vulnerabilities are listed in `vulnerabilities` and linked to the components they affect; the hosted API a provider's own client talks to is a `service`. |
| `report.html` | The readable report: a summary, every risk flag in one table (filter it by severity and type), the AI packages with their known vulnerabilities and a fix plan, every model grouped by maker with links to its lines, the MCP servers and model files, the names that were left out and why, and what the scan cannot see. Buttons at the top download the PDF, the findings as a spreadsheet and the AI-BOM. Works offline and prints cleanly. |
| `report.md` | The same report in Markdown, for a pull request, a ticket or a chat. |
| `models.csv` | One row per model, for a spreadsheet. |
| `packages.csv` | One row per AI package: version, evidence level, first proof line, and its known vulnerabilities, for a spreadsheet. |
| `packages.json` | The AI packages with all their evidence: the imports and calls that prove their use, an evidence level, and the known vulnerabilities of each exact version (OSV advisories, or `not_checked` with the reason). |
| `flags.json` | The risk flags of the scan, worst first: each has a rule id, a severity (`high`, `medium`, `low`, `info`), the place it was found and a one-line fix. Model risks (retired, deprecated, floating alias, licence) MCP risks (a credential in a config file, a shell string, an unpinned package, a very broad file system path), hardcoded keys, model file risks (a pickle that imports dangerous code, a misleading file name, a Keras Lambda layer, a file that could not be scanned) and `trust_remote_code`; the report shows them in a Flags section. In `aibom.cdx.json` each flag is an `aibom-engine:flag` property on the component it is about. Every rule is listed in [docs/how-it-works.md](docs/how-it-works.md#risk-flags). |
| `credentials.json` | Where hardcoded AI provider API keys were found: the provider, the rule, the file, the line and the length. Never the key itself, nor any part of it. Each one is also a `secret.api-key` flag. |
| `modelfiles.json` | The model weight files found in the project (`.pt`, `.pth`, `.pkl`, `.joblib`, `.ckpt`, `.npy`, `.npz`, `.h5`, `.keras`, `.safetensors`, `.gguf`, `.onnx`, and `.bin` files that are really pickles or zips): what each really is (judged by its content, not its name), whether it uses pickle, the dangerous imports found inside, and whether it could be fully scanned. Also the places where `trust_remote_code` is switched on. In `aibom.cdx.json` each live file is a `machine-learning-model` component with its format and scan status. Files are only read, never loaded. |
| `mcp.json`, `mcp.csv` | The MCP servers the project's config files declare (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`, `.codex/config.toml`, `claude_desktop_config.json`): how each is run, the file and line, and the names of its environment variables and headers (never their values). In `aibom.cdx.json` a local server is an `application` component and a remote one a `service`. |
| `flags.csv` | The same risk flags for a spreadsheet: severity, rule, type, finding, file, line, link and fix. |
| `aibom.sarif` | The risk flags as SARIF 2.1.0, the format GitHub code scanning and most CI security dashboards read: one result per flag, on its file and line. |
| `merged.json`, `findings.json`, `files.json`, `manifest.json` | Working data behind the reports; `aibom rebuild` uses them. |

For the same code, a scan on the same day writes the same `aibom.cdx.json`, `report.html`, `report.md` and
`models.csv`, byte for byte (`manifest.json` also records how long the scan took).

### What the columns mean

- **Status**: `retired` (calls fail), `deprecated` (retirement announced), `active`, or `not tracked`. Not tracked
  means aibom has no sourced record for that model; it is not a claim that the model is fine. Dates are for the
  maker's own API; a `*` marks code that uses Amazon Bedrock, Azure or Google Vertex AI, which set their own dates.
- **Pinned**: whether the name fixes one model version. `gpt-4o` is a *floating alias*: the provider can move it to
  a newer snapshot, and `gpt-4o-2024-08-06` would pin it.
- **License**: the license name, with `(conditional)` or `(non-commercial)` where that applies. Hosted models sold
  under a provider's terms (GPT, Claude, Gemini) show `Provider API terms`.
- **Evidence level** (in `models.csv` and the AI-BOM): `called` when live code passes the name into a call on an AI
  SDK, otherwise `declared`. `declared` means not proven, not unused. **Reachability** is always `not_verified`:
  aibom does not prove that a request from outside reaches the code.

How each of these is decided, and where the data comes from, is in [docs/how-it-works.md](docs/how-it-works.md).

## Optional: keep results in KorelexOne

aibom works fully on its own. If your team uses KorelexOne, you can also keep each scan's result there, next to your
other AI risk work. This is off until you turn it on.

1. In KorelexOne, open your project, then **Scan on my computer**, and select **Create key**. The key works for that one
   project only, and you can cancel it there at any time.
2. Run `aibom korelex connect` and paste the key. It is hidden as you paste it and kept in your own settings folder,
   readable by you only. It is never passed on the command line.
3. Scan as usual, then run `aibom korelex send`, or answer **Send** when aibom offers it after a scan.

The first time, aibom shows what will be sent and asks before sending. The exact result is saved next to the scan as
`korelex-result.json`, so you can open it first. It also says how many problems KorelexOne will show: KorelexOne adds
one problem for each AI package with known security problems, and aibom counts them the same way, so the numbers
match the project page.

If KorelexOne refuses the result (for example, the key was cancelled), aibom shows KorelexOne's own reason and what to
do. It says the network is the problem only when KorelexOne could not be reached at all.

**What is sent:** the names and versions of the AI models, AI packages, MCP servers and model files found, the
problems found, and the file and line where each one is.

**What is never sent:** your code, comments, keys or passwords, or absolute paths.

Typing `aibom` on its own and finishing a scan both offer to connect until you do. Choosing **Not now** never stops or
fails a scan. The offer appears only when you are at a terminal, never in CI or a script. `AIBOM_NO_KORELEX_PROMPT=1`
turns it off.

| Command | What it does |
| --- | --- |
| `aibom korelex connect` | Keep the key from your project page |
| `aibom korelex send [scan folder] [--yes]` | Send a finished scan (the newest by default) |
| `aibom korelex result --project <id> [--out file]` | Write the result file only, to upload on the project page yourself. Sends nothing |
| `aibom korelex status` | Say whether aibom is connected, and its version code |
| `aibom korelex disconnect` | Remove the key from this computer |

**Automatic checks from GitHub.** KorelexOne can also give you a check file for a GitHub repository. It runs aibom in
your own GitHub Actions on every change, shows each finding on the pull request, and sends the result to KorelexOne.
No key is needed: GitHub's signed identity token proves which repository sent the result. The step that sends it is
in this repository, in [`report/`](report/). Your code never leaves GitHub; the same facts as above are sent.

## What it does not do yet

- Read Go, Java or C# dependencies, or draw which package needs which: the dependency files are read for what a
  project depends on, not for the edges between packages.
- Find datasets, or hardcoded API keys in the git history (only the files on disk are read).
- Start an MCP server or list its tools, or see one declared outside the repository (a developer's own settings).
- Check Hugging Face revision pinning, read TensorFlow SavedModel or TFLite files, or look inside a model file that is encrypted,
  too large (a pickle over 1 GB), or compressed in a way not listed. Such files are reported as *not scanned*, which is never
  the same as safe.
- Apply a per-rule policy: `--fail-on` stops a build on a severity, not on chosen rules.
- See a model chosen at run time, from an environment variable, a settings page or a database. aibom reads code; it
  does not run your app.
- Find every model: about 1 in 5 is missed on unfamiliar code, mostly ids inside long lists and JSON catalogs.
  [Known misses](benchmark/README.md#known-misses).
- Track the lifecycle of every model: sourced records cover OpenAI, Anthropic and Google models today.
- Update its model and vulnerability data between releases: install a newer release for newer data.

## Contributing

Bug reports with a link to the code that was misread are the most useful contribution. To set up a development
environment, run the tests and the benchmark, or update the model data, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Releasing (maintainers)

Set the same new version in `pyproject.toml` and `aibom_engine/__init__.py`, merge to `main`, then tag that commit:

```bash
git tag vX.Y.Z
git push origin vX.Y.Z
```

The release workflow checks the tag against the version, runs the tests, builds the package and publishes the GitHub
release.

## License

Apache License 2.0, see [LICENSE](LICENSE). The bundled model data is derived in part from third-party sources; their
notices are in [NOTICE](NOTICE).

Built and maintained by [Korelex](https://korelex.ai).

# Getting started

## Install

```bash
pip install git+https://github.com/shah2017/sealwright
sealwright --version
```

## 1. Initialise a project

```bash
cd your-project
sealwright init
```

This writes `sealwright.json` with default sources for project-level agent configuration:
`.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json` and `AGENTS.md`. Missing sources are skipped. It
also creates your personal signing key in `~/.sealwright/keys/`, which is never written into the
project.

## 2. Tell it where your extensions live

Every agent keeps extensions somewhere different. Add each location once:

```bash
sealwright sources add skills-dir .agents/skills          # skills: folders that contain SKILL.md
sealwright sources add skills-dir ~/.my-agent/skills      # user-level locations work too
sealwright sources add hooks-config .my-agent/settings.json
sealwright sources add plugins-dir ~/.my-agent/plugins
sealwright sources add mcp-config ~/.my-agent/mcp.json
sealwright sources list
```

Paths are relative to the project, or absolute. `~` and `$VARS` are expanded.

To watch user-level setups that are not tied to one repository, create a dedicated project (for
example `~/.sealwright/global`) and point `--project` at it.

## 3. Review

```bash
sealwright check
```

On the first run there is no lock, so `check` lists the inventory and the findings, and exits 3.
Read the findings. For each one, decide whether to remove the extension, fix it, or accept it (see
"ignoring" in [configuration.md](configuration.md)).

## 4. Approve

```bash
sealwright lock --probe
```

`--probe` starts every stdio MCP server (and calls every HTTP one) to record the tools it serves.
Leave it out to lock configuration and files only. `lock` refuses to approve findings at or above
`fail_on` unless you pass `--accept-findings`.

Commit both files:

```bash
git add sealwright.json sealwright.lock
```

## 5. Verify from then on

```bash
sealwright check            # exit 0 = matches the lock, 3 = drift or findings
sealwright check -v         # include text diffs of what changed
sealwright check --probe    # also re-check live tool descriptions
```

When a change is expected (you upgraded a server), review the diff and approve just that extension:

```bash
sealwright approve mcp:github --probe
```

## 6. Enforce signatures (teams)

```bash
sealwright trust --add-self          # trust your own key
sealwright trust --add <teammate-public-key>
```

`check` now fails if the lock was edited by hand or signed by a key that is not trusted.
`sealwright keys` prints your public key to share with teammates.

## 7. Automate

- CI: [ci.md](ci.md)
- Agent session start: [hooks.md](hooks.md)

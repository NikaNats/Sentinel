# ECC for Codex CLI

This supplements the root `AGENTS.md` with a repo-local ECC baseline.

## Repo Skill

- Repo-generated Codex skill: `.agents/skills/Sentinel/SKILL.md`
- Claude-facing companion skill: `.claude/skills/Sentinel/SKILL.md`
- Keep user-specific credentials and private MCPs in `~/.codex/config.toml`, not in this repo.

## MCP Baseline

Treat `.codex/config.toml` as the default ECC-safe baseline for work in this repository.
As of 2026-12-14 the baseline ships with all MCP servers commented out and
multi-agent disabled (tool-schema diet): use codegraph + rg for local search,
and uncomment a server only when a task needs it.

## Multi-Agent Support

Currently disabled (`multi_agent = false` in `config.toml`, 2026-12-14
tool-schema diet); re-enable only for genuinely parallel exploration across
3+ independent modules. The role definitions below are dormant until then.

- Explorer: read-only evidence gathering
- Reviewer: correctness, security, and regression review
- Docs researcher: API and release-note verification

## Workflow Files

- `.claude/commands/feature-development.md`
- `.claude/commands/test-driven-development.md`
- `.claude/commands/refactoring.md`

Use these workflow files as reusable task scaffolds when the detected repository workflows recur.
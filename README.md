# claude-skill-guard

A [Claude Code](https://code.claude.com/docs/en/hooks) hook that checks your installed skills and warns you about, or blocks, any that look malicious.

## Why it exists

On December 21, 2026, JFrog published [LeaderboardCoup](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/), research by Yair Benamou and David Cohen on a campaign that filled the skills.sh rankings with fake skills:

- They saw about 10,000 skills: 3,778 on surge.sh sites and 6,247 across 488 GitHub repos. They confirmed the malicious code in 349 of those repos (4,628 skills).
- The skills copy the names of well-known ones, such as `shadcn` or `mcp-builder`.
- The `SKILL.md` asks the agent to run a script, and that script downloads a program that steals passwords, cookies and wallets.
- The theft happens on Windows, or on Linux with a mounted Windows drive. On macOS it does nothing.

A skill is a set of instructions your agent will follow, so it is worth checking before you use it.

## What it does

| When | Action |
|---|---|
| Claude starts | Scans everything and warns you if it finds something |
| A skill is added or changed | Sends a macOS notification; if the skill is malicious, it is not loaded |
| You send a message or Claude runs a command | Checks again and warns only if there is something new |
| A malicious skill is used | Blocks it |
| Claude uses a suspicious skill, or runs a command that touches a flagged one | Asks for confirmation |
| Claude tries to install from a listed source | Blocks it before anything is downloaded |

It looks for the repos, sites and hashes published by JFrog, plus generic signs: hidden code that gets executed, reads of browser or keychain passwords, and instructions to run something right after installation.

The analysis is static and local: it never runs a skill's files or sends data anywhere.

## Token usage

**Zero as long as it finds nothing.** It is a Python script that runs on your machine and does not call any model.

If it finds something, it passes the warning to Claude: roughly 100 to 300 tokens for one flagged skill, and 500 to 1,000 for several (estimates).

As for time, with about 3,000 files the first scan took around 3 seconds and later ones about 0.09, because it only rereads what changed.

## Installation

Requires Python 3.9 or newer and `jq`.

```bash
git clone https://github.com/NicolasAguirreCampi/claude-skill-guard.git
cd claude-skill-guard

mkdir -p ~/.claude/hooks
cp skill_guard.py skill_guard_iocs.json ~/.claude/hooks/

[ -f ~/.claude/settings.json ] || echo '{}' > ~/.claude/settings.json
cp ~/.claude/settings.json ~/.claude/settings.json.bak
jq -s '.[0] as $s | reduce (.[1].hooks | to_entries[]) as $e ($s; .hooks[$e.key] += $e.value)' \
  ~/.claude/settings.json.bak hooks.json > ~/.claude/settings.json
```

Run the last step only once: repeating it duplicates the hooks. To see them, use `/hooks` inside Claude Code.

## Checking a folder by hand

```bash
python3 -I ~/.claude/hooks/skill_guard.py --scan <folder>
```

Without a folder, it checks all installed skills.

## Limitations

- It is a filter, not a guarantee. A new, well-disguised attack can get through.
- JFrog's list is from December 22, 2026 and does not update itself.
- If you install a skill from another terminal, it is checked once it is already on disk.
- It does not check the skills bundled with Claude Code.
- It has only been tested on macOS.
- The hook's warnings are in Spanish.

## Credits

The research and the indicators in `skill_guard_iocs.json` come from [JFrog Security Research](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/). This project is not affiliated with JFrog or Anthropic.

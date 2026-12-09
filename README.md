# NDIST 2026

**Status**: Open for contributions
**Date**: 2026-12-09
**Project**: NDIST 2026

The community repository for the NDIST 2026 workshop in Puerto Rico.  It
holds the formal-methods skills and preludes written by the community, and,
in [`pq-tftp/`](pq-tftp/), the specification the December exercise starts
from.

---

## Start here

1. **The epic, [#4](https://github.com/Sigil-Logic/NDIST2026/issues/4).**
   Read it first.  It is the starting point for learning about the system and
   for planning your part in the exercise: it describes the
   post-quantum-authenticated TFTP firmware updater, links its six parts, F1
   to F6, and under each part one issue per role.  For an overview first,
   the [slides of the workshop talk](talks/2026-12-NDIST-Workshop-PQ-TFTP-Firmware-Updater-Kiniry.pdf)
   that opened the exercise on 2026-12-08 cover the system, what the
   exercise starts from, how the parts compose, and what each participant
   can produce.
2. **The board, [NDIST2026](https://github.com/orgs/Sigil-Logic/projects/25).**
   An ordinary Kanban board, nothing more.  Every issue and pull request in
   this repository is a card on it, in columns from Backlog to Done, so the
   whole exercise and where each piece of it stands fit on one page.  It is a
   view of the issues, not a separate place to work: comment, claim, and
   discuss on the issues themselves.
3. **[Contributing from your fork](#contributing-from-your-fork)**, below.
   Every contribution reaches this repository as a pull request from a fork,
   and the examples there show what one looks like.

## Contributing from your fork

You need no write access to this repository to contribute to it.  You work
in a *fork*, a copy of the repository under your own GitHub account that you
can push to, and when the work is ready to show, you open a *pull request*
from your fork back to this repository.  The pull request then appears in
[this repository's list](https://github.com/Sigil-Logic/NDIST2026/pulls),
where everyone in the exercise can read it and comment on single lines.

1. **Fork.**  Press **Fork** at the top of this repository's page.  GitHub
   creates `<you>/NDIST2026`.
2. **Clone your fork and make a branch for one piece of work.**

   ```bash
   gh repo fork Sigil-Logic/NDIST2026 --clone   # steps 1 and 2 together
   cd NDIST2026
   git switch -c skills/<tool>                  # or work/f1-<tool> for the exercise
   ```

   Without [`gh`](https://cli.github.com), fork on the web page and then:

   ```bash
   git clone https://github.com/<you>/NDIST2026.git
   cd NDIST2026
   git remote add upstream https://github.com/Sigil-Logic/NDIST2026.git
   git switch -c skills/<tool>
   ```

3. **Work and commit in your fork.**  A skill goes in `skills/<tool>/`.
   Exercise results go in `work/<part>/<github-id>-<tool>/`, for example
   `work/f2/kiniry-everparse/`.  Push the branch to your fork with
   `git push -u origin <branch>`.  Nobody else sees it yet.
4. **Open the pull request.**  On your fork's page, GitHub offers
   **Compare & pull request** for a branch you have just pushed, and, on
   the branch's own page, **Contribute → Open pull request** at any time.
   Either one opens a pull
   request into `Sigil-Logic/NDIST2026`, branch `main`, from your fork's
   branch; check those two names at the top of the form.  From the command
   line:

   ```bash
   gh pr create --repo Sigil-Logic/NDIST2026 --base main --head <you>:<branch>
   ```

   To ask for comments on unfinished work, choose **Create draft pull
   request**, and mark it ready later.
5. **Name the issue it answers.**  Put `Refs #15`, with your issue's number,
   in the description.  GitHub then shows the pull request in that issue's
   timeline, so whoever follows the issue finds your work.  Use `Closes #15`
   only for work that finishes the issue: it closes the issue on merge.

Every later push to the same branch of your fork updates the pull request,
so you answer review by committing and pushing again.  A maintainer merges
it once it has been reviewed.  When `main` here moves on, press **Sync fork**
on your fork's page, or run `git pull upstream main` in your clone.

### Examples to copy

| Pull request | Opened from | What it shows |
|---|---|---|
| [#42](https://github.com/Sigil-Logic/NDIST2026/pull/42), an ACL2 skill and prelude, by Grant Jurgensen | `gjurgensen:skills/acl2` | The homework: one tool's skill and prelude, adapted from the author's own skill file |
| [#39](https://github.com/Sigil-Logic/NDIST2026/pull/39), a SAL skill and prelude | `kiniry:skills/sal` | The homework again, with the trigger test from [`CONTRIBUTING.md`](CONTRIBUTING.md) reported in the description |
| [#43](https://github.com/Sigil-Logic/NDIST2026/pull/43), an EverParse skill and prelude | `kiniry:skills/everparse` | The homework for a tool whose guarantees stop at its generated code |
| [#44](https://github.com/Sigil-Logic/NDIST2026/pull/44), F2 in EverParse | `kiniry:work/f2-everparse` | Exercise work: verified validators for the codec, checked against the trace corpus, answering [#15](https://github.com/Sigil-Logic/NDIST2026/issues/15) |

## What is here

| | |
|---|---|
| `skills/` | One directory per tool: a skill, a prelude, and optional examples |
| `templates/` | The forms to fill in |
| `smoke/` | A smoke test for every tool on the shared server, and `ndist-smoke`, which runs them ([`smoke/README.md`](smoke/README.md)) |
| [`pq-tftp/`](pq-tftp/) | The December exercise: a post-quantum-authenticated TFTP firmware updater in six parts, under its own license, CC BY-NC-SA 4.0.  Start at its [README](pq-tftp/README.md) |
| [`pq-tftp/icd/`](pq-tftp/icd/) | The Digital ICD: the concept of operations, domain model, requirements, product-line model, architecture, language-independent design, and C API, for groups to refine into their own formalisms.  Also as one document, in [PDF](pq-tftp/icd/rendered/pqtftp-icd.pdf) and [HTML](pq-tftp/icd/rendered/pqtftp-icd.html).  Use as much or as little of it as you wish, or start from the IETF RFCs it cites, included in [`pq-tftp/standards/rfc/`](pq-tftp/standards/rfc/) |
| [`pq-tftp/traces/`](pq-tftp/traces/) | The trace corpus: protocol traces labeled accept or reject, so that specifications in different formalisms can be judged against the same behavior |
| [`talks/`](talks/) | The slides of the talks, as PDFs: the 2026-11-13 pre-meeting talk and the 2026-12-08 [workshop talk](talks/2026-12-NDIST-Workshop-PQ-TFTP-Firmware-Updater-Kiniry.pdf) |
| [issues](https://github.com/Sigil-Logic/NDIST2026/issues) | The exercise's work, starting from its epic, [#4](https://github.com/Sigil-Logic/NDIST2026/issues/4), and laid out on the [board](https://github.com/orgs/Sigil-Logic/projects/25).  Each of the six parts has an issue, and under it one issue per role: specification, red team, construction, and, for F1 and F2, retrofit.  Claim one or two by commenting with your tool; several people can hold one.  Results land as pull requests under `work/<part>/<github-id>-<tool>/`, for example `work/f1/kiniry-cryptol/` |

Work on the exercise begins here before December and continues after it.

## What a skill is

A *skill* is a directory containing a `SKILL.md` file that teaches a coding
agent how to use one tool well.  Only its name and one-line description stay
in the agent's context; the body is loaded when a task matches the
description.  Skills are plain files, so they are versioned, reviewed, and
shared like code.

A *prelude* is the domain knowledge you would give a new PhD student on their
first day with your tool: the conventions, the traps, the things that are
obvious to you and to nobody else.

This repository collects both, one pair per tool, from the people who know
those tools best.

## The homework

Between the 2026-11-13 pre-meeting and the December workshop, each
participant (or small team) contributes:

1. **A skill** for the formal-methods tool you know best.
2. **A prelude** capturing the domain knowledge behind it.

The community target is about 30 skills by December.  In December you apply
your own skill to one part of a post-quantum-authenticated TFTP firmware
updater, [`pq-tftp/`](pq-tftp/), and we find out whether it forced
traceability back to the source or reproduced the failure the
[pre-meeting talk](talks/2026-11-13-NDIST-Pre-Meeting-Coding-Agent-Foundations-Kiniry.pdf)
describes: fourteen properties proved, ten divergences from the RFC, and no
proof that could have caught any of them.

## Getting started

1. Copy [`templates/SKILL.md`](templates/SKILL.md) to
   `skills/<your-tool>/SKILL.md` and fill in the five parts.  The template
   carries comments explaining each section; delete them as you go.
2. Copy [`templates/PRELUDE.md`](templates/PRELUDE.md) to
   `skills/<your-tool>/PRELUDE.md`.
3. Read [`skills/example-cryptol/`](skills/example-cryptol/) for a worked
   example.
4. Test it, then open a pull request from your fork, as
   [Contributing from your fork](#contributing-from-your-fork) describes.
   [`CONTRIBUTING.md`](CONTRIBUTING.md) has the details.

## The five parts of a formal-methods skill

| Part | What it does |
|---|---|
| **Trigger** | A description precise enough to load the skill when, and only when, it applies |
| **Procedure** | The steps an expert follows, in order, including how to invoke the tool |
| **Acceptance** | What counts as done, stated so that the tool itself can check it |
| **Prohibitions** | The shortcuts that defeat the checker, such as `sorry`, new axioms, or weakened properties |
| **Traceability** | Each property names the requirement and the source text it captures |

The acceptance criterion is what makes a skill checker-backed: the work is
done when the tool reports success, independent of the agent's own assessment
of its work.

Five parts are the requirement.  The template offers several more, each
earned by a skill we run in production: how to invoke the tool, enough
syntax that an agent does not invent any, a catalog of what the tool's
failures mean, and the order in which an expert spends effort.  Add the ones
your tool needs.  [`CONTRIBUTING.md`](CONTRIBUTING.md) says when each one
pays for itself.

## Reference

- Claude Code skills: https://code.claude.com/docs/en/skills
- Writing your first skill: https://code.claude.com/docs/en/skills#getting-started
- Claude Code setup: https://code.claude.com/docs/en/setup
- Model Context Protocol: https://modelcontextprotocol.io

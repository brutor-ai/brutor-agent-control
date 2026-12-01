<!-- brutor-contribution -->
Thank you for the contribution. This is how it gets in:

1. **Checks here.** The workflow *Contribution* checks that every commit has a `Signed-off-by:` line
   with your name and address as its author (the Developer Certificate of Origin: `git commit -s`),
   that there is no merge commit, and that every changed path is one the maintainers can take: no new
   top-level path, no `enterprise` directory, no symbolic link. It notes a change to a file that a
   tool writes (the recorded API documents, generated types, the root lock; `.github/contribution.json`
   lists them, each with the command that writes it): keep it, so that the checks pass, and the
   maintainers write it again on their side. The repository checks and each component's workflow run
   too. Fix what fails by pushing to this branch.
2. **Review and import.** This repository is published from the maintainers' repository, which also
   holds the Enterprise Edition, so a pull request is not merged here. A maintainer reviews it here; its
   commits are then imported there, with you as their author and a line that links back to this pull
   request. The full test suite runs on the import, and its review is the review of record. If the
   import is refused (a conflict with a change of theirs, for instance), a maintainer says why here.
3. **Merged upstream.** The next sync publishes the change to `main`. This pull request is then closed
   as merged upstream, with the label `merged-upstream` and a comment that names the sync.

[CONTRIBUTING.md](https://github.com/brutor-ai/brutor-agent-control/blob/main/CONTRIBUTING.md) has the whole flow and the rules for every change.

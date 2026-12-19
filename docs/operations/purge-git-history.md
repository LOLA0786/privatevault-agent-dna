# Purge the large files from git history

The tip of the repository no longer contains `data/amlsim/transactions.csv`
(about 61 MB) or anything under `rust/target/`. Both are still in older
commits, and the pack is still about 391 MB because of them. Rewriting
history is the owner's decision. Nothing in CI or in a pull request
should do it.

`scripts/purge-history.sh` prints the `git filter-repo` command. It
rewrites this clone only when you pass `--apply`, and it never pushes.

## What it removes

- `data/amlsim/transactions.csv` on every commit
- `rust/target/**`
- any `*.rlib` or `*.rmeta` that was committed outside that directory

Accounts and alerts under `data/amlsim/` stay. The transactions file,
if you still want it locally, is a synthetic stand-in from
`tools/generate_amlsim_sample.py`. That script is not the AMLSim dataset.

## Before you run it

1. Install [git-filter-repo](https://github.com/newren/git-filter-repo).
   On Debian or Ubuntu: `apt-get install git-filter-repo`.
2. Make sure every collaborator knows a force-push is coming. After the
   rewrite, old commit ids are invalid. Open pull requests will need to
   be rebased onto the new history.
3. Run the dry run and read the command:

```bash
scripts/purge-history.sh
```

## Rewrite this clone

```bash
scripts/purge-history.sh --apply
```

`git filter-repo` removes the `origin` remote when it finishes, so a
later `git push` cannot happen by accident. Add the remote back only
when you mean to update it:

```bash
git remote add origin <url>
git push --force --all
git push --force --tags
```

Force-pushing is not part of the script. Anyone who already cloned
must reclone, or reset onto the new history. A normal `git pull` will
not reconcile the two histories.

## Afterward

`.gitignore` already ignores `data/amlsim/transactions.csv`, `rust/target/`,
`*.rlib` and `*.rmeta`, so a later build or sample generation does not
put them back. `git count-objects -vH` should show a much smaller pack
after `git gc`.

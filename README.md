# Workbench

This branch holds only `.github/workflows/workbench.yml`. It is this fork's default
branch so the workflow can be started from the Actions tab; it never merges anywhere.

Work-in-progress branches are pushed here as `wb/...` and tested on GitHub's free
runners before anything goes to the upstream pull requests
(`happenings-community/requests-and-offers`). Each run is public, so its log is the proof.

Start a run: Actions > Workbench Sweettest > Run workflow, with the branch (e.g. `wb/691`)
and the targets (`all`, or a space-separated list).

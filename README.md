# Vigilance GitHub Action

> **Vigilance 1.0 is retired.** It gets no more updates, and this action now stops the job without installing anything. Vigilance 2.0 installs from the join link your company gets at https://vigihq.com/trial.

## What to do

Remove the `uses: vigihq/vigi-action` step from your workflow. Every version of this
action now fails at its install step, and a workflow that keeps the step fails with it.

Vigilance is commercial software from Modul4r Solutions.

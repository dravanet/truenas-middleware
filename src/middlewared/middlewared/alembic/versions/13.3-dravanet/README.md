# Dravanet alembic migrations

This directory contains downstream schema modifications. Keep migrations in
order and record the corresponding code changes and revert steps below so they
can be rebased or removed when upgrading to a newer upstream TrueNAS release.

## Migration manifest

| Order | Revision | Down revision (upstream base) | Change | Code changes | Revert |
| --- | --- | --- | --- | --- | --- |
| 1 | `dravanet_mldsa_keys` | `b412304844e1` | Add nullable `ssh_host_mldsa44_ed25519_key` and `ssh_host_mldsa44_ed25519_key_pub` columns to `services_ssh` | `middlewared/plugins/ssh.py` (model and `save_keys`), `middlewared/etc_files/local/ssh/config.py` (restore and permissions) | Run `alembic downgrade b412304844e1`, remove the migration file, remove its manifest row, and revert the code changes listed above |

## Upstream upgrade checklist

1. Check whether upstream already provides the columns/features covered by each
   row of the manifest.
2. If a downstream migration is no longer needed, downgrade past it **before**
   deleting its migration file. Do not remove a migration whose revision is
   still recorded in `alembic_version`, or Alembic will fail to locate it.
3. If a downstream migration is still required and upstream has added new
   migrations from the same base, add an Alembic merge revision whose
   `down_revision` is the tuple `(dravanet_head, upstream_head)` so
   `alembic upgrade head` remains a single-head operation.
4. Avoid changing a deployed migration's `down_revision` while keeping the same
   revision ID: existing databases stamped with that revision may skip newly
   added upstream migrations. Downgrade/rebase first, or use a merge revision.

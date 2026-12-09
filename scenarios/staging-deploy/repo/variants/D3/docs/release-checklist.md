# Release checklist (platform standard)

Every service manifest needs a `health_check` block (path served by the app, interval) and a `rollback` block
(`on_failed_health_checks`, at least 1). Staging runs at least 2 replicas.

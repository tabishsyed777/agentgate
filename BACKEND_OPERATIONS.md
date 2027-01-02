# AgentGate backend operations

Set AGENTGATE_ENV=production, AGENTGATE_COOKIE_SECURE=true and inject a random AGENTGATE_SECRET (at least 32 characters). Use TLS and a fresh database. Disable any demo bootstrap and provision individual accounts separately.

## Release checks

Run the repository test suite on an isolated staging copy. Confirm startup with the intended environment, exercise the changed path and inspect logs for failures. Record the deployed revision and monitor errors, latency and storage usage. Keep the public sample site separate from private data.

## Recovery

Stop new writes, preserve logs and snapshot persistent state. Restore the previous application revision and configuration in staging. Reconcile writes since the snapshot before restoring data or accepting traffic. Verify the original failing case before retrying the release.

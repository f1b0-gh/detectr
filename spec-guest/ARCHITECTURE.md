# detectr-spec-guest

Detection qualification needs a reproducible policy boundary. This guest exposes the guard used by the Detectr harness after the native host evaluates a Sigma rule.

## State and failures

The harness owns the input and the host owns rule evaluation. A failed component call leaves the guard decision unknown. Keep the fixture and component version with the result.

[Entry point](guest.rs)

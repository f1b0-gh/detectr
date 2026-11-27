# Why these checks are separate

LSASS access is a signal requiring context. A trusted tool name, signer or host
inventory label alone cannot establish the purpose of the exact access.

1. Process provenance identifies the unique process instance at the event time.
   Validate its identity before deriving its binary hash. A reused PID is insufficient.
2. Asset criticality describes the affected asset. The installed diagnostic
   exception requires tier 3; that number alone cannot authorize an activity.
3. Binary classification must explicitly approve this diagnostic binary. Generic
   benign reputation or a valid signature does not satisfy this obligation.
4. Activity authorization must name this exact event occurrence. An approval for
   another access cannot be borrowed, even on the same host or by the same user.

The reviewed policy and all four facts are required by the installed exception.
Missing, expired, inapplicable or conflicting evidence remains unresolved. This is
an organizational exception, not proof that authorized activity cannot be abused.

Ask only for missing evidence that can change this assessment. A process-to-hash
request follows usable process proof; do not substitute a name or unrelated hash.
Pipelinr schedules acquisition and accounts for budgets. Enrichr retains provider
assertions and their validity; a cache read never extends validity. Historical
replay keeps its original evidence and cutoff; current reassessment is new work.

Incoming IOC alerts remain independent of this investigation. No guidance text,
reference, tool recommendation or model output supplies execution permission.

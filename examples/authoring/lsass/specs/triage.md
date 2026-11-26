---
type: Specification
title: "LSASS executable decisions"
---

# LSASS evidence obligations

Each example invokes the shared Detectr guard through the async component ABI. Expected decisions and complete requests are authored independently of the observed result.

## approved

```lo-spec
{
  "id": "approved",
  "setup": [
    "setup.md#approved"
  ],
  "targets": {
    "wasip3": {
      "binding": "detectr.decision",
      "input": {},
      "expect": {
        "format": "detectr.guard-spec-observation/1",
        "implementation_sha256": "712d56a6c86cd13861e33559798a47a26fb68fb2bb58eb12aeac75750cb72105",
        "package_sha256": "d01d7fd4409e25634ab48f308b6e0c24e208a6c96202bf33d47ee2899705926a",
        "policy_sha256": "8f730dc80955904a6c916162a9862afc15a8f9fb3928ed5d47cb9e7dc0c4cd09",
        "disposition": "dismiss",
        "requests": []
      }
    }
  }
}
```

## missing-process

```lo-spec
{
  "id": "missing-process",
  "setup": [
    "setup.md#missing-process"
  ],
  "targets": {
    "wasip3": {
      "binding": "detectr.decision",
      "input": {},
      "expect": {
        "format": "detectr.guard-spec-observation/1",
        "implementation_sha256": "712d56a6c86cd13861e33559798a47a26fb68fb2bb58eb12aeac75750cb72105",
        "package_sha256": "d01d7fd4409e25634ab48f308b6e0c24e208a6c96202bf33d47ee2899705926a",
        "policy_sha256": "8f730dc80955904a6c916162a9862afc15a8f9fb3928ed5d47cb9e7dc0c4cd09",
        "disposition": "needs_evidence",
        "requests": [
          {
            "tenant": "acme",
            "subject": {
              "kind": "process",
              "value": "process-1"
            },
            "role": "process_provenance",
            "source": "process",
            "event_at": 15,
            "evaluated_at": 20,
            "max_age": 30
          }
        ]
      }
    }
  }
}
```

## missing-binary

```lo-spec
{
  "id": "missing-binary",
  "setup": [
    "setup.md#missing-binary"
  ],
  "targets": {
    "wasip3": {
      "binding": "detectr.decision",
      "input": {},
      "expect": {
        "format": "detectr.guard-spec-observation/1",
        "implementation_sha256": "712d56a6c86cd13861e33559798a47a26fb68fb2bb58eb12aeac75750cb72105",
        "package_sha256": "d01d7fd4409e25634ab48f308b6e0c24e208a6c96202bf33d47ee2899705926a",
        "policy_sha256": "8f730dc80955904a6c916162a9862afc15a8f9fb3928ed5d47cb9e7dc0c4cd09",
        "disposition": "needs_evidence",
        "requests": [
          {
            "tenant": "acme",
            "subject": {
              "kind": "hash",
              "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "role": "hash_reputation",
            "source": "binary",
            "event_at": 15,
            "evaluated_at": 20,
            "max_age": 30
          }
        ]
      }
    }
  }
}
```

## expired-process

```lo-spec
{
  "id": "expired-process",
  "setup": [
    "setup.md#expired-process"
  ],
  "targets": {
    "wasip3": {
      "binding": "detectr.decision",
      "input": {},
      "expect": {
        "format": "detectr.guard-spec-observation/1",
        "implementation_sha256": "712d56a6c86cd13861e33559798a47a26fb68fb2bb58eb12aeac75750cb72105",
        "package_sha256": "d01d7fd4409e25634ab48f308b6e0c24e208a6c96202bf33d47ee2899705926a",
        "policy_sha256": "8f730dc80955904a6c916162a9862afc15a8f9fb3928ed5d47cb9e7dc0c4cd09",
        "disposition": "inconclusive",
        "requests": []
      }
    }
  }
}
```

## expired-activity

```lo-spec
{
  "id": "expired-activity",
  "setup": [
    "setup.md#expired-activity"
  ],
  "targets": {
    "wasip3": {
      "binding": "detectr.decision",
      "input": {},
      "expect": {
        "format": "detectr.guard-spec-observation/1",
        "implementation_sha256": "712d56a6c86cd13861e33559798a47a26fb68fb2bb58eb12aeac75750cb72105",
        "package_sha256": "d01d7fd4409e25634ab48f308b6e0c24e208a6c96202bf33d47ee2899705926a",
        "policy_sha256": "8f730dc80955904a6c916162a9862afc15a8f9fb3928ed5d47cb9e7dc0c4cd09",
        "disposition": "inconclusive",
        "requests": []
      }
    }
  }
}
```

## other-process

```lo-spec
{
  "id": "other-process",
  "setup": [
    "setup.md#other-process"
  ],
  "targets": {
    "wasip3": {
      "binding": "detectr.decision",
      "input": {},
      "expect": {
        "format": "detectr.guard-spec-observation/1",
        "implementation_sha256": "712d56a6c86cd13861e33559798a47a26fb68fb2bb58eb12aeac75750cb72105",
        "package_sha256": "d01d7fd4409e25634ab48f308b6e0c24e208a6c96202bf33d47ee2899705926a",
        "policy_sha256": "8f730dc80955904a6c916162a9862afc15a8f9fb3928ed5d47cb9e7dc0c4cd09",
        "disposition": "inconclusive",
        "requests": []
      }
    }
  }
}
```

## other-activity

```lo-spec
{
  "id": "other-activity",
  "setup": [
    "setup.md#other-activity"
  ],
  "targets": {
    "wasip3": {
      "binding": "detectr.decision",
      "input": {},
      "expect": {
        "format": "detectr.guard-spec-observation/1",
        "implementation_sha256": "712d56a6c86cd13861e33559798a47a26fb68fb2bb58eb12aeac75750cb72105",
        "package_sha256": "d01d7fd4409e25634ab48f308b6e0c24e208a6c96202bf33d47ee2899705926a",
        "policy_sha256": "8f730dc80955904a6c916162a9862afc15a8f9fb3928ed5d47cb9e7dc0c4cd09",
        "disposition": "inconclusive",
        "requests": []
      }
    }
  }
}
```

## unapproved-binary

```lo-spec
{
  "id": "unapproved-binary",
  "setup": [
    "setup.md#unapproved-binary"
  ],
  "targets": {
    "wasip3": {
      "binding": "detectr.decision",
      "input": {},
      "expect": {
        "format": "detectr.guard-spec-observation/1",
        "implementation_sha256": "712d56a6c86cd13861e33559798a47a26fb68fb2bb58eb12aeac75750cb72105",
        "package_sha256": "d01d7fd4409e25634ab48f308b6e0c24e208a6c96202bf33d47ee2899705926a",
        "policy_sha256": "8f730dc80955904a6c916162a9862afc15a8f9fb3928ed5d47cb9e7dc0c4cd09",
        "disposition": "escalate",
        "requests": []
      }
    }
  }
}
```

## denied-activity

```lo-spec
{
  "id": "denied-activity",
  "setup": [
    "setup.md#denied-activity"
  ],
  "targets": {
    "wasip3": {
      "binding": "detectr.decision",
      "input": {},
      "expect": {
        "format": "detectr.guard-spec-observation/1",
        "implementation_sha256": "712d56a6c86cd13861e33559798a47a26fb68fb2bb58eb12aeac75750cb72105",
        "package_sha256": "d01d7fd4409e25634ab48f308b6e0c24e208a6c96202bf33d47ee2899705926a",
        "policy_sha256": "8f730dc80955904a6c916162a9862afc15a8f9fb3928ed5d47cb9e7dc0c4cd09",
        "disposition": "escalate",
        "requests": []
      }
    }
  }
}
```

## expired-review

```lo-spec
{
  "id": "expired-review",
  "setup": [
    "setup.md#expired-review"
  ],
  "targets": {
    "wasip3": {
      "binding": "detectr.decision",
      "input": {},
      "expect": {
        "format": "detectr.guard-spec-observation/1",
        "implementation_sha256": "712d56a6c86cd13861e33559798a47a26fb68fb2bb58eb12aeac75750cb72105",
        "package_sha256": "d01d7fd4409e25634ab48f308b6e0c24e208a6c96202bf33d47ee2899705926a",
        "policy_sha256": "8f730dc80955904a6c916162a9862afc15a8f9fb3928ed5d47cb9e7dc0c4cd09",
        "disposition": "inconclusive",
        "requests": []
      }
    }
  }
}
```


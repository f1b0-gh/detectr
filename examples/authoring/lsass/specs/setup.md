---
type: Specification
title: "LSASS inputs"
---

# Shared package and case inputs

```lo-spec-setup
{
  "id": "base",
  "input": {
    "format": "detectr.spec-case/1",
    "implementation_sha256": "712d56a6c86cd13861e33559798a47a26fb68fb2bb58eb12aeac75750cb72105",
    "package": {
      "checks": [
        {
          "max_age": 30,
          "role": "process_provenance",
          "rule_id": "lsass",
          "source": "process",
          "subject_field": "process.id"
        },
        {
          "max_age": 30,
          "role": "asset_criticality",
          "rule_id": "lsass",
          "source": "asset",
          "subject_field": "host.id"
        },
        {
          "max_age": 30,
          "role": "hash_reputation",
          "rule_id": "lsass",
          "source": "binary",
          "subject_from": {
            "kind": "process_sha256",
            "source": "process"
          }
        },
        {
          "max_age": 30,
          "role": "activity_authorization",
          "rule_id": "lsass",
          "source": "activity",
          "subject_field": "activity.id"
        }
      ],
      "format": "detectr.package/1",
      "guidance": [
        {
          "guide_sha256": "a3a80abd48f35d2afd752bead5f0800ba5c300b6b5c0aacd6f31a533aedf4b4b",
          "rule_id": "lsass"
        }
      ],
      "id": "lsass",
      "mode": "streaming",
      "revision": "1",
      "rules": "title: LSASS access\nid: lsass\nlogsource:\n  product: windows\n  category: process_access\ndetection:\n  sel:\n    TargetImage|endswith: \\lsass.exe\n  condition: sel\n"
    },
    "policy": {
      "format": "detectr.decision-policy/1",
      "id": "lsass-diagnostic",
      "package_sha256": "d01d7fd4409e25634ab48f308b6e0c24e208a6c96202bf33d47ee2899705926a",
      "profile": "approved_diagnostic_process_v1",
      "review": {
        "reference": "local-regression",
        "reviewed_at": 10,
        "reviewer": "synthetic-fixture",
        "status": "reviewed",
        "valid_until": 30
      },
      "revision": "1",
      "rule_id": "lsass"
    },
    "batch": {
      "format": "detectr.batch/1",
      "tenant": "acme",
      "evaluated_at": 20,
      "events": [
        {
          "id": "e1",
          "at": 15,
          "logsource": {
            "product": "windows",
            "category": "process_access"
          },
          "fields": {
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "process.id": "process-1",
            "host.id": "asset-1",
            "activity.id": "e1"
          }
        }
      ]
    }
  }
}
```

```lo-spec-setup
{
  "id": "approved",
  "use": [
    "setup.md#base"
  ],
  "input": {
    "snapshots": [
      {
        "format": "enrichr.snapshot/1",
        "source": "process",
        "revision": "fixture-1",
        "records": [
          {
            "id": "process-record",
            "tenant": "acme",
            "role": "process_provenance",
            "subject": {
              "kind": "process",
              "value": "process-1"
            },
            "value": {
              "kind": "provenance",
              "value": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "asset",
        "revision": "fixture-1",
        "records": [
          {
            "id": "asset-record",
            "tenant": "acme",
            "role": "asset_criticality",
            "subject": {
              "kind": "asset",
              "value": "asset-1"
            },
            "value": {
              "kind": "criticality",
              "value": 3
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "binary",
        "revision": "fixture-1",
        "records": [
          {
            "id": "binary-record",
            "tenant": "acme",
            "role": "hash_reputation",
            "subject": {
              "kind": "hash",
              "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "value": {
              "kind": "classification",
              "value": "approved_diagnostic_binary"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "activity",
        "revision": "fixture-1",
        "records": [
          {
            "id": "activity-record",
            "tenant": "acme",
            "role": "activity_authorization",
            "subject": {
              "kind": "activity",
              "value": "e1"
            },
            "value": {
              "kind": "authorization",
              "value": true
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      }
    ],
    "batch": {
      "format": "detectr.batch/1",
      "tenant": "acme",
      "evaluated_at": 20,
      "events": [
        {
          "id": "e1",
          "at": 15,
          "logsource": {
            "product": "windows",
            "category": "process_access"
          },
          "fields": {
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "process.id": "process-1",
            "host.id": "asset-1",
            "activity.id": "e1"
          }
        }
      ]
    }
  }
}
```

```lo-spec-setup
{
  "id": "missing-process",
  "use": [
    "setup.md#base"
  ],
  "input": {
    "snapshots": [
      {
        "format": "enrichr.snapshot/1",
        "source": "asset",
        "revision": "fixture-1",
        "records": [
          {
            "id": "asset-record",
            "tenant": "acme",
            "role": "asset_criticality",
            "subject": {
              "kind": "asset",
              "value": "asset-1"
            },
            "value": {
              "kind": "criticality",
              "value": 3
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "binary",
        "revision": "fixture-1",
        "records": [
          {
            "id": "binary-record",
            "tenant": "acme",
            "role": "hash_reputation",
            "subject": {
              "kind": "hash",
              "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "value": {
              "kind": "classification",
              "value": "approved_diagnostic_binary"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "activity",
        "revision": "fixture-1",
        "records": [
          {
            "id": "activity-record",
            "tenant": "acme",
            "role": "activity_authorization",
            "subject": {
              "kind": "activity",
              "value": "e1"
            },
            "value": {
              "kind": "authorization",
              "value": true
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      }
    ],
    "batch": {
      "format": "detectr.batch/1",
      "tenant": "acme",
      "evaluated_at": 20,
      "events": [
        {
          "id": "e1",
          "at": 15,
          "logsource": {
            "product": "windows",
            "category": "process_access"
          },
          "fields": {
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "process.id": "process-1",
            "host.id": "asset-1",
            "activity.id": "e1"
          }
        }
      ]
    }
  }
}
```

```lo-spec-setup
{
  "id": "missing-binary",
  "use": [
    "setup.md#base"
  ],
  "input": {
    "snapshots": [
      {
        "format": "enrichr.snapshot/1",
        "source": "process",
        "revision": "fixture-1",
        "records": [
          {
            "id": "process-record",
            "tenant": "acme",
            "role": "process_provenance",
            "subject": {
              "kind": "process",
              "value": "process-1"
            },
            "value": {
              "kind": "provenance",
              "value": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "asset",
        "revision": "fixture-1",
        "records": [
          {
            "id": "asset-record",
            "tenant": "acme",
            "role": "asset_criticality",
            "subject": {
              "kind": "asset",
              "value": "asset-1"
            },
            "value": {
              "kind": "criticality",
              "value": 3
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "activity",
        "revision": "fixture-1",
        "records": [
          {
            "id": "activity-record",
            "tenant": "acme",
            "role": "activity_authorization",
            "subject": {
              "kind": "activity",
              "value": "e1"
            },
            "value": {
              "kind": "authorization",
              "value": true
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      }
    ],
    "batch": {
      "format": "detectr.batch/1",
      "tenant": "acme",
      "evaluated_at": 20,
      "events": [
        {
          "id": "e1",
          "at": 15,
          "logsource": {
            "product": "windows",
            "category": "process_access"
          },
          "fields": {
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "process.id": "process-1",
            "host.id": "asset-1",
            "activity.id": "e1"
          }
        }
      ]
    }
  }
}
```

```lo-spec-setup
{
  "id": "expired-process",
  "use": [
    "setup.md#base"
  ],
  "input": {
    "snapshots": [
      {
        "format": "enrichr.snapshot/1",
        "source": "process",
        "revision": "fixture-1",
        "records": [
          {
            "id": "process-record",
            "tenant": "acme",
            "role": "process_provenance",
            "subject": {
              "kind": "process",
              "value": "process-1"
            },
            "value": {
              "kind": "provenance",
              "value": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 20
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "asset",
        "revision": "fixture-1",
        "records": [
          {
            "id": "asset-record",
            "tenant": "acme",
            "role": "asset_criticality",
            "subject": {
              "kind": "asset",
              "value": "asset-1"
            },
            "value": {
              "kind": "criticality",
              "value": 3
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "binary",
        "revision": "fixture-1",
        "records": [
          {
            "id": "binary-record",
            "tenant": "acme",
            "role": "hash_reputation",
            "subject": {
              "kind": "hash",
              "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "value": {
              "kind": "classification",
              "value": "approved_diagnostic_binary"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "activity",
        "revision": "fixture-1",
        "records": [
          {
            "id": "activity-record",
            "tenant": "acme",
            "role": "activity_authorization",
            "subject": {
              "kind": "activity",
              "value": "e1"
            },
            "value": {
              "kind": "authorization",
              "value": true
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      }
    ],
    "batch": {
      "format": "detectr.batch/1",
      "tenant": "acme",
      "evaluated_at": 20,
      "events": [
        {
          "id": "e1",
          "at": 15,
          "logsource": {
            "product": "windows",
            "category": "process_access"
          },
          "fields": {
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "process.id": "process-1",
            "host.id": "asset-1",
            "activity.id": "e1"
          }
        }
      ]
    }
  }
}
```

```lo-spec-setup
{
  "id": "expired-activity",
  "use": [
    "setup.md#base"
  ],
  "input": {
    "snapshots": [
      {
        "format": "enrichr.snapshot/1",
        "source": "process",
        "revision": "fixture-1",
        "records": [
          {
            "id": "process-record",
            "tenant": "acme",
            "role": "process_provenance",
            "subject": {
              "kind": "process",
              "value": "process-1"
            },
            "value": {
              "kind": "provenance",
              "value": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "asset",
        "revision": "fixture-1",
        "records": [
          {
            "id": "asset-record",
            "tenant": "acme",
            "role": "asset_criticality",
            "subject": {
              "kind": "asset",
              "value": "asset-1"
            },
            "value": {
              "kind": "criticality",
              "value": 3
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "binary",
        "revision": "fixture-1",
        "records": [
          {
            "id": "binary-record",
            "tenant": "acme",
            "role": "hash_reputation",
            "subject": {
              "kind": "hash",
              "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "value": {
              "kind": "classification",
              "value": "approved_diagnostic_binary"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "activity",
        "revision": "fixture-1",
        "records": [
          {
            "id": "activity-record",
            "tenant": "acme",
            "role": "activity_authorization",
            "subject": {
              "kind": "activity",
              "value": "e1"
            },
            "value": {
              "kind": "authorization",
              "value": true
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 20
          }
        ]
      }
    ],
    "batch": {
      "format": "detectr.batch/1",
      "tenant": "acme",
      "evaluated_at": 20,
      "events": [
        {
          "id": "e1",
          "at": 15,
          "logsource": {
            "product": "windows",
            "category": "process_access"
          },
          "fields": {
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "process.id": "process-1",
            "host.id": "asset-1",
            "activity.id": "e1"
          }
        }
      ]
    }
  }
}
```

```lo-spec-setup
{
  "id": "other-process",
  "use": [
    "setup.md#base"
  ],
  "input": {
    "snapshots": [
      {
        "format": "enrichr.snapshot/1",
        "source": "process",
        "revision": "fixture-1",
        "records": [
          {
            "id": "process-record",
            "tenant": "acme",
            "role": "process_provenance",
            "subject": {
              "kind": "process",
              "value": "another-process"
            },
            "value": {
              "kind": "provenance",
              "value": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "asset",
        "revision": "fixture-1",
        "records": [
          {
            "id": "asset-record",
            "tenant": "acme",
            "role": "asset_criticality",
            "subject": {
              "kind": "asset",
              "value": "asset-1"
            },
            "value": {
              "kind": "criticality",
              "value": 3
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "binary",
        "revision": "fixture-1",
        "records": [
          {
            "id": "binary-record",
            "tenant": "acme",
            "role": "hash_reputation",
            "subject": {
              "kind": "hash",
              "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "value": {
              "kind": "classification",
              "value": "approved_diagnostic_binary"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "activity",
        "revision": "fixture-1",
        "records": [
          {
            "id": "activity-record",
            "tenant": "acme",
            "role": "activity_authorization",
            "subject": {
              "kind": "activity",
              "value": "e1"
            },
            "value": {
              "kind": "authorization",
              "value": true
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      }
    ],
    "batch": {
      "format": "detectr.batch/1",
      "tenant": "acme",
      "evaluated_at": 20,
      "events": [
        {
          "id": "e1",
          "at": 15,
          "logsource": {
            "product": "windows",
            "category": "process_access"
          },
          "fields": {
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "process.id": "process-1",
            "host.id": "asset-1",
            "activity.id": "e1"
          }
        }
      ]
    }
  }
}
```

```lo-spec-setup
{
  "id": "other-activity",
  "use": [
    "setup.md#base"
  ],
  "input": {
    "snapshots": [
      {
        "format": "enrichr.snapshot/1",
        "source": "process",
        "revision": "fixture-1",
        "records": [
          {
            "id": "process-record",
            "tenant": "acme",
            "role": "process_provenance",
            "subject": {
              "kind": "process",
              "value": "process-1"
            },
            "value": {
              "kind": "provenance",
              "value": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "asset",
        "revision": "fixture-1",
        "records": [
          {
            "id": "asset-record",
            "tenant": "acme",
            "role": "asset_criticality",
            "subject": {
              "kind": "asset",
              "value": "asset-1"
            },
            "value": {
              "kind": "criticality",
              "value": 3
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "binary",
        "revision": "fixture-1",
        "records": [
          {
            "id": "binary-record",
            "tenant": "acme",
            "role": "hash_reputation",
            "subject": {
              "kind": "hash",
              "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "value": {
              "kind": "classification",
              "value": "approved_diagnostic_binary"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "activity",
        "revision": "fixture-1",
        "records": [
          {
            "id": "activity-record",
            "tenant": "acme",
            "role": "activity_authorization",
            "subject": {
              "kind": "activity",
              "value": "another-activity"
            },
            "value": {
              "kind": "authorization",
              "value": true
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      }
    ],
    "batch": {
      "format": "detectr.batch/1",
      "tenant": "acme",
      "evaluated_at": 20,
      "events": [
        {
          "id": "e1",
          "at": 15,
          "logsource": {
            "product": "windows",
            "category": "process_access"
          },
          "fields": {
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "process.id": "process-1",
            "host.id": "asset-1",
            "activity.id": "e1"
          }
        }
      ]
    }
  }
}
```

```lo-spec-setup
{
  "id": "unapproved-binary",
  "use": [
    "setup.md#base"
  ],
  "input": {
    "snapshots": [
      {
        "format": "enrichr.snapshot/1",
        "source": "process",
        "revision": "fixture-1",
        "records": [
          {
            "id": "process-record",
            "tenant": "acme",
            "role": "process_provenance",
            "subject": {
              "kind": "process",
              "value": "process-1"
            },
            "value": {
              "kind": "provenance",
              "value": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "asset",
        "revision": "fixture-1",
        "records": [
          {
            "id": "asset-record",
            "tenant": "acme",
            "role": "asset_criticality",
            "subject": {
              "kind": "asset",
              "value": "asset-1"
            },
            "value": {
              "kind": "criticality",
              "value": 3
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "binary",
        "revision": "fixture-1",
        "records": [
          {
            "id": "binary-record",
            "tenant": "acme",
            "role": "hash_reputation",
            "subject": {
              "kind": "hash",
              "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "value": {
              "kind": "classification",
              "value": "benign"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "activity",
        "revision": "fixture-1",
        "records": [
          {
            "id": "activity-record",
            "tenant": "acme",
            "role": "activity_authorization",
            "subject": {
              "kind": "activity",
              "value": "e1"
            },
            "value": {
              "kind": "authorization",
              "value": true
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      }
    ],
    "batch": {
      "format": "detectr.batch/1",
      "tenant": "acme",
      "evaluated_at": 20,
      "events": [
        {
          "id": "e1",
          "at": 15,
          "logsource": {
            "product": "windows",
            "category": "process_access"
          },
          "fields": {
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "process.id": "process-1",
            "host.id": "asset-1",
            "activity.id": "e1"
          }
        }
      ]
    }
  }
}
```

```lo-spec-setup
{
  "id": "denied-activity",
  "use": [
    "setup.md#base"
  ],
  "input": {
    "snapshots": [
      {
        "format": "enrichr.snapshot/1",
        "source": "process",
        "revision": "fixture-1",
        "records": [
          {
            "id": "process-record",
            "tenant": "acme",
            "role": "process_provenance",
            "subject": {
              "kind": "process",
              "value": "process-1"
            },
            "value": {
              "kind": "provenance",
              "value": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "asset",
        "revision": "fixture-1",
        "records": [
          {
            "id": "asset-record",
            "tenant": "acme",
            "role": "asset_criticality",
            "subject": {
              "kind": "asset",
              "value": "asset-1"
            },
            "value": {
              "kind": "criticality",
              "value": 3
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "binary",
        "revision": "fixture-1",
        "records": [
          {
            "id": "binary-record",
            "tenant": "acme",
            "role": "hash_reputation",
            "subject": {
              "kind": "hash",
              "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "value": {
              "kind": "classification",
              "value": "approved_diagnostic_binary"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "activity",
        "revision": "fixture-1",
        "records": [
          {
            "id": "activity-record",
            "tenant": "acme",
            "role": "activity_authorization",
            "subject": {
              "kind": "activity",
              "value": "e1"
            },
            "value": {
              "kind": "authorization",
              "value": false
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      }
    ],
    "batch": {
      "format": "detectr.batch/1",
      "tenant": "acme",
      "evaluated_at": 20,
      "events": [
        {
          "id": "e1",
          "at": 15,
          "logsource": {
            "product": "windows",
            "category": "process_access"
          },
          "fields": {
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "process.id": "process-1",
            "host.id": "asset-1",
            "activity.id": "e1"
          }
        }
      ]
    }
  }
}
```

```lo-spec-setup
{
  "id": "expired-review",
  "use": [
    "setup.md#base"
  ],
  "input": {
    "snapshots": [
      {
        "format": "enrichr.snapshot/1",
        "source": "process",
        "revision": "fixture-1",
        "records": [
          {
            "id": "process-record",
            "tenant": "acme",
            "role": "process_provenance",
            "subject": {
              "kind": "process",
              "value": "process-1"
            },
            "value": {
              "kind": "provenance",
              "value": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "asset",
        "revision": "fixture-1",
        "records": [
          {
            "id": "asset-record",
            "tenant": "acme",
            "role": "asset_criticality",
            "subject": {
              "kind": "asset",
              "value": "asset-1"
            },
            "value": {
              "kind": "criticality",
              "value": 3
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "binary",
        "revision": "fixture-1",
        "records": [
          {
            "id": "binary-record",
            "tenant": "acme",
            "role": "hash_reputation",
            "subject": {
              "kind": "hash",
              "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "value": {
              "kind": "classification",
              "value": "approved_diagnostic_binary"
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      },
      {
        "format": "enrichr.snapshot/1",
        "source": "activity",
        "revision": "fixture-1",
        "records": [
          {
            "id": "activity-record",
            "tenant": "acme",
            "role": "activity_authorization",
            "subject": {
              "kind": "activity",
              "value": "e1"
            },
            "value": {
              "kind": "authorization",
              "value": true
            },
            "observed_at": 10,
            "retrieved_at": 12,
            "applies_from": 0,
            "applies_until": 25,
            "expires_at": 40
          }
        ]
      }
    ],
    "batch": {
      "format": "detectr.batch/1",
      "tenant": "acme",
      "evaluated_at": 30,
      "events": [
        {
          "id": "e1",
          "at": 15,
          "logsource": {
            "product": "windows",
            "category": "process_access"
          },
          "fields": {
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "process.id": "process-1",
            "host.id": "asset-1",
            "activity.id": "e1"
          }
        }
      ]
    }
  }
}
```


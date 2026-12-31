# Iceberg fixture dependencies architecture

Detection tests need consistent Iceberg tables. This Maven project selects the JVM dependencies used by the fixture writer.

## How it works

The dependency set combines the Spark runtime for Iceberg, storage clients and compression support. The Python writer uses that environment to prepare the fixture data.

## State and failure handling

The manifest owns the dependency choices. The writer owns the output location. Resolve missing or incompatible dependencies before interpreting a failed write as a detection failure.

## Source

- [../iceberg_fixture_writer.py](../iceberg_fixture_writer.py)
- [pom.xml](pom.xml)

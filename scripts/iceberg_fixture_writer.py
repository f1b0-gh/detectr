"""Small Apache Iceberg JVM writer for bounded qualification fixtures.

PyIceberg independently reads each committed snapshot. Apache Iceberg assigns
partition/field/row IDs and writes the manifests and Parquet footer metadata.
"""
import os

import jpype
from pyiceberg.table import StaticTable


def java(name):
    if not jpype.isJVMStarted():
        jpype.startJVM("-Xmx384m", "-XX:ActiveProcessorCount=2", classpath=os.environ["DETECTR_ICEBERG_CLASSPATH"].split(os.pathsep),
                       convertStrings=True)
    return jpype.JClass(name)


def iceberg(name):
    return java("org.apache.iceberg." + name)


class FixtureCatalog:
    def __init__(self, catalog, io_properties):
        self.catalog = catalog
        self.io_properties = io_properties

    @classmethod
    def rest(cls, url, io_properties):
        catalog = iceberg("rest.RESTCatalog")()
        props = {"uri": url.split("/v1/")[0], "warehouse": "s3://warehouse",
                 "token": "rsigma-fixture-token", "io-impl": "org.apache.iceberg.aws.s3.S3FileIO",
                 "s3.path-style-access": "true", "client.region": "us-east-1",
                 **io_properties}
        catalog.initialize("qualification", props)
        return cls(catalog, io_properties)

    def create_table(self, identifier, *, schema, partition_spec, properties, sort_order=None):
        schema = iceberg("SchemaParser").fromJson(schema.model_dump_json(by_alias=True))
        spec = iceberg("PartitionSpecParser").fromJson(schema, partition_spec.model_dump_json(by_alias=True))
        name = iceberg("catalog.TableIdentifier").of(*identifier)
        builder = self.catalog.buildTable(name, schema).withPartitionSpec(spec).withProperties(properties)
        if sort_order:
            builder.withSortOrder(iceberg("SortOrderParser").fromJson(schema, sort_order.model_dump_json(by_alias=True)))
        table = FixtureTable(builder.create(), self.io_properties)
        if table.read().metadata.format_version != 3:
            raise ValueError("fixture catalog did not create an Iceberg v3 table")
        return table


class FixtureTable:
    def __init__(self, table, io_properties):
        self.table = table
        self.io_properties = io_properties

    def read(self):
        metadata = self.table.operations().current().metadataFileLocation()
        return StaticTable.from_metadata(metadata, properties=self.io_properties)

    def append(self, rows, *, snapshot_properties=None, overwrite=False):
        table = self.table
        schema, spec = table.schema(), table.spec()
        columns = [(field.name(), str(field.type())) for field in schema.columns()]
        parquet = iceberg("FileFormat").PARQUET
        factory = (iceberg("data.GenericFileWriterFactory$Builder")(table)
                   .dataFileFormat(parquet).dataSchema(schema).build())
        files = iceberg("io.OutputFileFactory").builderFor(table, 0, 0).format(parquet).build()
        record_wrapper = iceberg("data.InternalRecordWrapper")(schema.asStruct())
        record_type = iceberg("data.GenericRecord")
        key_type = iceberg("PartitionKey")
        writers = {}
        if overwrite:
            commit = table.newOverwrite().overwriteByRowFilter(iceberg("expressions.Expressions").alwaysTrue())
        else:
            commit = table.newFastAppend()
        try:
            for row in rows:
                if set(row) != {name for name, _ in columns}:
                    raise ValueError("fixture row differs from declared schema")
                record = record_type.create(schema)
                for name, kind in columns:
                    value = row[name]
                    if value is not None:
                        if kind == "timestamptz_ns":
                            sec, nano = divmod(value, 1_000_000_000)
                            instant = java("java.time.Instant").ofEpochSecond(sec, nano)
                            value = java("java.time.OffsetDateTime").ofInstant(instant, java("java.time.ZoneOffset").UTC)
                        elif kind == "long":
                            value = jpype.JLong(value)
                        elif kind != "string":
                            raise ValueError(f"unsupported fixture column type {kind}")
                    record.setField(name, value)
                key = key_type(spec, schema)
                key.partition(record_wrapper.wrap(record))
                if key not in writers:
                    writers[key] = factory.newDataWriter(files.newOutputFile(spec, key), spec, key)
                writers[key].write(record)
        finally:
            for writer in writers.values():
                writer.close()
        for writer in writers.values():
            if overwrite:
                commit.addFile(writer.toDataFile())
            else:
                commit.appendFile(writer.toDataFile())
        for name, value in (snapshot_properties or {}).items():
            commit.set(name, value)
        commit.commit()

    def evolve_partition(self, desired, schema, revision):
        tx = self.table.newTransaction()
        update = tx.updateSpec()
        for field in self.table.spec().fields():
            update.removeField(field.name())
        for field in desired.fields:
            source = schema.find_field(field.source_id).name
            term = iceberg("expressions.Expressions").transform(source,
                iceberg("transforms.Transforms").fromString(str(field.transform)))
            update.addField(field.name, term)
        update.commit()
        tx.updateProperties().set("pipeline.contract.revision", str(revision)).commit()
        tx.commitTransaction()

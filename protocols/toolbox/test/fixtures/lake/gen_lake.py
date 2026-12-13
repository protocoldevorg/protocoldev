"""Generates the fixtures of the inspector of the tables of Iceberg and of Delta Lake.

The fixtures come from two real implementations:

* the table of Apache Iceberg is written by ``pyiceberg`` (Apache-2.0), which
  writes the metadata of the table, the list of the manifests of every
  snapshot, and the manifests themselves in Avro;
* the table of Delta Lake is written by ``deltalake`` (Apache-2.0), the
  library of Delta Lake in Rust, which writes the commits of the log.

Every value that the fixtures carry is read a second time by the library that
wrote it, and the reading becomes the expectation of the test.

The script writes:

* ``iceberg-metadata.json`` — the metadata of the table of Iceberg;
* ``iceberg-manifest-list.avro`` — the list of the manifests of the last snapshot;
* ``iceberg-manifest.avro`` — a manifest of the table of Iceberg;
* ``delta-00000000000000000000.json`` … — the commits of the log of Delta Lake;
* ``fixtures.json`` — the list of the files of the fixtures;
* ``expectations.json`` — the values that the two libraries read.
"""

import json
import os
import shutil
from pathlib import Path

import pyarrow as pa
from deltalake import DeltaTable, write_deltalake
from pyiceberg.avro.file import AvroFile
from pyiceberg.catalog import load_catalog
from pyiceberg.io.pyarrow import PyArrowFileIO
from pyiceberg.partitioning import PartitionField, PartitionSpec
from pyiceberg.schema import Schema
from pyiceberg.transforms import IdentityTransform
from pyiceberg.types import DoubleType, LongType, NestedField, StringType, TimestampType

HERE = Path(__file__).resolve().parent
WORK = Path(os.environ.get("PROTOCOLDEV_LAKE_WORK", "/tmp/protocoldev-lake-fixtures"))


def build_iceberg() -> dict:
    """Writes the table of Iceberg and returns the files and the expectations."""
    root = WORK / "iceberg"
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    warehouse = root / "warehouse"
    warehouse.mkdir()

    catalog = load_catalog(
        "lake",
        type="sql",
        uri=f"sqlite:///{root / 'catalog.db'}",
        warehouse=f"file://{warehouse}",
    )
    catalog.create_namespace("events")

    schema = Schema(
        NestedField(1, "event_id", LongType(), required=True),
        NestedField(2, "country", StringType(), required=True),
        NestedField(3, "amount", DoubleType(), required=True),
        NestedField(4, "occurred_at", TimestampType(), required=False),
    )
    spec = PartitionSpec(
        PartitionField(source_id=2, field_id=1000, transform=IdentityTransform(), name="country")
    )
    table = catalog.create_table("events.clicks", schema=schema, partition_spec=spec)

    arrow_schema = pa.schema(
        [
            pa.field("event_id", pa.int64(), nullable=False),
            pa.field("country", pa.string(), nullable=False),
            pa.field("amount", pa.float64(), nullable=False),
            pa.field("occurred_at", pa.timestamp("us"), nullable=True),
        ]
    )

    def rows(ids, countries, amounts, times, extra=None):
        columns = {
            "event_id": pa.array(ids, pa.int64()),
            "country": pa.array(countries, pa.string()),
            "amount": pa.array(amounts, pa.float64()),
            "occurred_at": pa.array(times, pa.int64()).cast(pa.timestamp("us")),
        }
        used = arrow_schema
        if extra:
            columns["session_id"] = pa.array(extra, pa.string())
            used = pa.schema(list(arrow_schema) + [pa.field("session_id", pa.string(), nullable=True)])
        return pa.table(columns, schema=used)

    # The first snapshot holds three rows in two partitions.
    table.append(rows([1, 2, 3], ["de", "fr", "de"], [10.5, 20.25, 30.0], [1700000000000000, 1700000100000000, 1700000200000000]))
    # The second snapshot adds a partition.
    table.append(rows([4, 5], ["us", "us"], [40.5, 50.0], [1700000300000000, 1700000400000000]))
    # The third snapshot changes the schema and adds a column.
    update = table.update_schema()
    update.add_column("session_id", StringType())
    update.commit()
    table.append(rows([6], ["de"], [60.0], [1700000500000000], ["abc-123"]))
    # The fourth snapshot overwrites the partition of France.
    table.overwrite(
        rows([7], ["fr"], [70.0], [1700000600000000]),
        overwrite_filter="country = 'fr'",
    )

    metadata_path = Path(str(table.metadata_location).replace("file://", ""))
    metadata = json.loads(metadata_path.read_text())
    current = table.current_snapshot()
    manifest_list_path = Path(str(current.manifest_list).replace("file://", ""))

    # The manifest of the data of the last snapshot, and the manifest of the
    # deletions that the overwrite wrote.
    entries_path = None
    deletes_path = None
    for manifest in current.manifests(table.io):
        path = Path(str(manifest.manifest_path).replace("file://", ""))
        with AvroFile(table.io.new_input(manifest.manifest_path)) as avro:
            statuses = [record._data[0] for record in avro]
        if 2 in statuses and entries_path is None:
            entries_path = path
        elif manifest.content == 1 and deletes_path is None:
            deletes_path = path
        elif entries_path is None:
            entries_path = path

    (HERE / "iceberg-metadata.json").write_text(json.dumps(metadata, indent=1))
    shutil.copyfile(manifest_list_path, HERE / "iceberg-manifest-list.avro")
    shutil.copyfile(entries_path, HERE / "iceberg-manifest.avro")
    if deletes_path is not None:
        shutil.copyfile(deletes_path, HERE / "iceberg-delete-manifest.avro")

    # The expectations: the values that pyiceberg reads back.
    manifests = []
    with AvroFile(PyArrowFileIO().new_input(str(manifest_list_path))) as avro:
        names = [field.name for field in avro.schema.fields]
        for record in avro:
            entry = dict(zip(names, record._data))
            manifests.append(
                {
                    "file": os.path.basename(str(entry["manifest_path"])),
                    "length": int(entry["manifest_length"]),
                    "specId": int(entry["partition_spec_id"]),
                    "content": int(entry["content"]),
                    "sequenceNumber": int(entry["sequence_number"]),
                    "minSequenceNumber": int(entry["min_sequence_number"]),
                    "addedSnapshotId": str(entry["added_snapshot_id"]),
                    "addedFiles": int(entry["added_files_count"]),
                    "existingFiles": int(entry["existing_files_count"]),
                    "deletedFiles": int(entry["deleted_files_count"]),
                    "addedRows": int(entry["added_rows_count"]),
                    "partitions": [
                        {
                            "containsNull": bool(item[0]),
                            "lowerBound": item[2].decode() if item[2] else None,
                            "upperBound": item[3].decode() if item[3] else None,
                        }
                        for item in entry["partitions"]
                    ],
                }
            )

    def read_entries(path):
        found = []
        with AvroFile(PyArrowFileIO().new_input(str(path))) as avro:
            names = [field.name for field in avro.schema.fields]
            for record in avro:
                entry = dict(zip(names, record._data))
                data_file = entry["data_file"]
                found.append(
                    {
                        "status": int(entry["status"]),
                        "snapshotId": str(entry["snapshot_id"]) if entry["snapshot_id"] is not None else None,
                        "file": os.path.basename(str(data_file._data[1])),
                        "format": str(data_file._data[2]),
                        "content": int(data_file._data[0]),
                        "partition": {key: value for key, value in zip(["country"], data_file._data[3]._data)},
                        "recordCount": int(data_file._data[4]),
                        "fileSize": int(data_file._data[5]),
                        "lowerBounds": {key: value.hex() for key, value in pairs_of(data_file._data[10]).items()},
                    }
                )
        return found

    entries = read_entries(entries_path)
    deletes = read_entries(deletes_path) if deletes_path is not None else []


    snapshots = []
    for snapshot in table.snapshots():
        summaries = snapshot.summary
        snapshots.append(
            {
                "id": str(snapshot.snapshot_id),
                "parentId": str(snapshot.parent_snapshot_id) if snapshot.parent_snapshot_id else None,
                "sequenceNumber": int(snapshot.sequence_number),
                "operation": getattr(summaries.get("operation"), "value", summaries.get("operation")),
                "addedFiles": int(summaries.get("added-data-files") or 0),
                "totalFiles": int(summaries.get("total-data-files") or 0),
                "totalRecords": int(summaries.get("total-records") or 0),
                "schemaId": int(snapshot.schema_id) if snapshot.schema_id is not None else None,
            }
        )

    schemas = []
    for item in table.metadata.schemas:
        schemas.append(
            {
                "id": int(item.schema_id),
                "fields": [
                    {"id": int(field.field_id), "name": field.name, "type": str(field.field_type), "required": field.required}
                    for field in item.fields
                ],
            }
        )

    return {
        "metadataFile": "iceberg-metadata.json",
        "manifestListFile": "iceberg-manifest-list.avro",
        "manifestFile": "iceberg-manifest.avro",
        "deleteManifestFile": "iceberg-delete-manifest.avro" if deletes_path is not None else None,
        "expectations": {
            "tableUuid": str(table.metadata.table_uuid),
            "currentSnapshotId": str(table.metadata.current_snapshot_id),
            "currentSchemaId": int(table.metadata.current_schema_id),
            "snapshots": snapshots,
            "schemas": schemas,
            "manifests": manifests,
            "entries": entries,
            "deletes": deletes,
        },
    }


def pairs_of(value):
    """Reads a map of Avro, which the reader of pyiceberg gives as a dictionary."""
    if value is None:
        return {}
    if hasattr(value, "items"):
        return {int(key): item for key, item in value.items()}
    return {int(pair._data[0]): pair._data[1] for pair in value}


def build_delta() -> dict:
    """Writes the table of Delta Lake and returns the files and the expectations."""
    root = WORK / "delta"
    if root.exists():
        shutil.rmtree(root)
    table_path = root / "events"

    schema = pa.schema(
        [
            pa.field("event_id", pa.int64(), nullable=False),
            pa.field("country", pa.string(), nullable=False),
            pa.field("amount", pa.float64(), nullable=False),
        ]
    )

    def rows(ids, countries, amounts, extra=None):
        columns = {
            "event_id": pa.array(ids, pa.int64()),
            "country": pa.array(countries, pa.string()),
            "amount": pa.array(amounts, pa.float64()),
        }
        used = schema
        if extra:
            columns["session_id"] = pa.array(extra, pa.string())
            used = pa.schema(list(schema) + [pa.field("session_id", pa.string(), nullable=True)])
        return pa.table(columns, schema=used)

    write_deltalake(
        str(table_path),
        rows([1, 2, 3], ["de", "fr", "de"], [10.5, 20.25, 30.0]),
        mode="overwrite",
        partition_by=["country"],
        name="clicks",
    )
    write_deltalake(
        str(table_path),
        rows([4, 5], ["us", "us"], [40.5, 50.0]),
        mode="append",
        partition_by=["country"],
    )
    write_deltalake(
        str(table_path),
        rows([6], ["de"], [60.0], ["abc-123"]),
        mode="overwrite",
        schema_mode="overwrite",
    )

    log = table_path / "_delta_log"
    commits = []
    for path in sorted(log.glob("*.json")):
        shutil.copyfile(path, HERE / f"delta-{path.name}")
        commits.append(f"delta-{path.name}")

    # The expectations: the values that the library of Delta Lake reads back.
    table = DeltaTable(str(table_path))
    history = []
    for snapshot in sorted(table.history(), key=lambda item: int(item.get("version", 0))):
        metrics = snapshot.get("operationMetrics") or {}
        history.append(
            {
                "version": int(snapshot.get("version", 0)),
                "operation": str(snapshot.get("operation")),
                "timestamp": snapshot.get("timestamp"),
                "added": int(metrics.get("num_added_files", 0) or 0),
                "removed": int(metrics.get("num_removed_files", 0) or 0),
                "rows": int(metrics.get("num_added_rows", 0) or 0),
            }
        )

    commits_expected = []
    for path in sorted(log.glob("*.json")):
        actions = []
        for line in path.read_text().splitlines():
            if not line.strip():
                continue
            action = json.loads(line)
            for key, value in action.items():
                if key == "add":
                    actions.append(
                        {
                            "kind": "add",
                            "path": value["path"],
                            "size": int(value["size"]),
                            "partitionValues": value.get("partitionValues", {}),
                            "records": int(json.loads(value["stats"])["numRecords"]) if value.get("stats") else None,
                        }
                    )
                elif key == "remove":
                    actions.append(
                        {
                            "kind": "remove",
                            "path": value["path"],
                            "size": int(value["size"]) if value.get("size") is not None else None,
                            "partitionValues": value.get("partitionValues", {}),
                        }
                    )
                elif key == "metaData":
                    parsed = json.loads(value["schemaString"])
                    actions.append(
                        {
                            "kind": "metadata",
                            "name": value.get("name"),
                            "partitionColumns": value.get("partitionColumns", []),
                            "fields": [field["name"] for field in parsed["fields"]],
                        }
                    )
                elif key == "commitInfo":
                    actions.append(
                        {
                            "kind": "commitInfo",
                            "operation": value.get("operation"),
                            "engine": value.get("engineInfo") or value.get("clientVersion"),
                            "added": int(value.get("operationMetrics", {}).get("num_added_files", 0) or 0),
                            "removed": int(value.get("operationMetrics", {}).get("num_removed_files", 0) or 0),
                        }
                    )
                elif key == "protocol":
                    actions.append(
                        {
                            "kind": "protocol",
                            "minReaderVersion": value.get("minReaderVersion"),
                            "minWriterVersion": value.get("minWriterVersion"),
                        }
                    )
        commits_expected.append({"file": f"delta-{path.name}", "actions": actions})

    return {
        "commits": commits,
        "expectations": {
            "version": table.version(),
            "history": history,
            "commits": commits_expected,
            "schemaFields": [field.name for field in table.schema().fields],
        },
    }


def main() -> None:
    iceberg = build_iceberg()
    delta = build_delta()
    fixtures = {
        "iceberg": {
            "metadata": iceberg["metadataFile"],
            "manifestList": iceberg["manifestListFile"],
            "manifest": iceberg["manifestFile"],
        },
        "delta": {"commits": delta["commits"]},
    }
    expectations = {"iceberg": iceberg["expectations"], "delta": delta["expectations"]}
    (HERE / "fixtures.json").write_text(json.dumps(fixtures, indent=1))
    (HERE / "expectations.json").write_text(json.dumps(expectations, indent=1))
    print(
        "Wrote the fixtures of the lakes: "
        f"{len(iceberg['expectations']['snapshots'])} snapshots of Iceberg, "
        f"{len(iceberg['expectations']['manifests'])} manifests, "
        f"{len(iceberg['expectations']['entries'])} entries, and "
        f"{len(delta['commits'])} commits of Delta Lake."
    )


if __name__ == "__main__":
    main()

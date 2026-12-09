"""Generates the Parquet fixtures of the Protocol Toolbox.

The files are written with pyarrow (Apache License 2.0) so that the footer
that the inspector parses is produced by a real Parquet implementation.
"""

import decimal
import json
import os

import pyarrow as pa
import pyarrow.parquet as pq

HERE = os.path.dirname(os.path.abspath(__file__))


def basic_table():
    return pa.table(
        {
            "id": pa.array([1, 2, 3, 4, 5], pa.int64()),
            "name": pa.array(["alpha", "beta", "gamma", "delta", "epsilon"], pa.string()),
            "score": pa.array([1.5, 2.25, None, 4.0, 5.125], pa.float64()),
            "active": pa.array([True, False, True, True, False], pa.bool_()),
        }
    )


def nested_table():
    return pa.table(
        {
            "event": pa.array(
                [
                    {"id": 1, "tags": ["a", "b"], "meta": {"host": "node-1"}},
                    {"id": 2, "tags": [], "meta": {"host": "node-2"}},
                    {"id": 3, "tags": ["c"], "meta": {"host": "node-3"}},
                ],
                pa.struct(
                    [
                        pa.field("id", pa.int32()),
                        pa.field("tags", pa.list_(pa.string())),
                        pa.field("meta", pa.struct([pa.field("host", pa.string())])),
                    ]
                )
            ),
            "amount": pa.array([decimal.Decimal("10.500"), decimal.Decimal("20.250"), decimal.Decimal("30.125")], pa.decimal128(12, 3)),
        }
    )


def write(name, table, **kwargs):
    path = os.path.join(HERE, name)
    pq.write_table(table, path, **kwargs)
    with open(path, "rb") as handle:
        payload = handle.read()
    print(f"{name}: {len(payload)} bytes")


def main():
    table = basic_table()
    write("basic-snappy.parquet", table, compression="snappy")
    write("basic-uncompressed.parquet", table, compression="none")
    write("basic-zstd.parquet", table, compression="zstd")
    write("basic-dictionary.parquet", table, compression="snappy", use_dictionary=True, write_statistics=True)
    write(
        "row-groups.parquet",
        table,
        compression="snappy",
        row_group_size=2,
        write_statistics=True,
        data_page_version="2.0",
    )
    write("nested.parquet", nested_table(), compression="snappy")

    # The expectations of the test suite, written by the same implementation
    # that produced the files.
    expectations = {}
    for name in [
        "basic-snappy.parquet",
        "basic-uncompressed.parquet",
        "basic-zstd.parquet",
        "basic-dictionary.parquet",
        "row-groups.parquet",
        "nested.parquet",
    ]:
        meta = pq.read_metadata(os.path.join(HERE, name))
        expectations[name] = {
            "rows": meta.num_rows,
            "rowGroups": meta.num_row_groups,
            "columns": meta.num_columns,
            "createdBy": meta.created_by,
            "rowGroupRows": [meta.row_group(index).num_rows for index in range(meta.num_row_groups)],
            "compression": sorted({meta.row_group(0).column(index).compression for index in range(meta.num_columns)}),
            "encodings": sorted(
                {
                    encoding
                    for index in range(meta.num_columns)
                    for encoding in meta.row_group(0).column(index).encodings
                }
            ),
        }
    with open(os.path.join(HERE, "expectations.json"), "w", encoding="utf-8") as handle:
        json.dump(expectations, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print("expectations.json written")


if __name__ == "__main__":
    main()

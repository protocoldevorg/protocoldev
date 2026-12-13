# The fixtures of the inspector of the tables of Iceberg and of Delta Lake

Every fixture of this folder comes from a **real implementation**, and every
value that the fixtures carry was read a second time by the library that
wrote it. The reading of the second library is the expectation of the test
suite.

## The table of Apache Iceberg

The table is written by the package **`pyiceberg`** (Apache-2.0), the Python
implementation of Apache Iceberg. It holds:

| File | What it is |
| --- | --- |
| `iceberg-metadata.json` | The metadata of the table: the two schemas, the partition specification, the five snapshots with their summaries, the log of the snapshots, and the log of the metadata. |
| `iceberg-manifest-list.avro` | The list of the manifests of the last snapshot, in Avro, compressed with `deflate`. |
| `iceberg-manifest.avro` | A manifest of the table: the entries with their status, their file, their partition, their number of records, and the bounds of their columns. |

The table went through five snapshots:

1. the first snapshot writes three rows in two partitions (`de` and `fr`);
2. the second snapshot adds the partition `us`;
3. the third snapshot **changes the schema**: it adds the column
   `session_id`, and the metadata keeps the two schemas and says which
   snapshot uses which one;
4. the fourth snapshot **overwrites** the partition of France, and its
   operation is `delete`;
5. the fifth snapshot writes the file of France again.

The expectations of `expectations.json` hold what `pyiceberg` reads back:
the chain of the parents of the snapshots, the summaries, the fields of the
two schemas, the manifests of the list with their counts and their bounds,
and the entries of the manifest with the bounds of the columns.

The identifiers of the snapshots are larger than `2^53`, so the test suite
compares them as text: the inspector keeps every digit, and the metadata is
parsed with a reader that does not round the numbers.

## The table of Delta Lake

The table is written by the package **`deltalake`** (Apache-2.0), the Rust
implementation of Delta Lake. The three files of `_delta_log` hold the three
commits:

| File | What it is |
| --- | --- |
| `delta-00000000000000000000.json` | The first commit: the protocol, the metadata of the table with its schema and its partition, the two files that it adds, and the `commitInfo`. |
| `delta-00000000000000000001.json` | The second commit: the file of the partition `us` that it adds. |
| `delta-00000000000000000002.json` | The third commit: the metadata with the column `session_id`, the three files that it removes, and the file that it adds. |

The log writes **one action per line**, and a commit ends with its action
`commitInfo`; the inspector groups the lines into commits the same way.

The expectations hold the history that `deltalake` reads back (the version,
the operation, the moment, and the number of the files that every commit
added and removed) and the actions of every commit.

## The sources and their licences

| Source | Licence | What it gives |
| --- | --- | --- |
| [`pyiceberg`](https://github.com/apache/iceberg-python) | Apache-2.0 | The table of Iceberg, the metadata, the manifests, and the second reading of every value. |
| [`deltalake`](https://github.com/delta-io/delta-rs) | Apache-2.0 | The table of Delta Lake, the commits, and the second reading of every value. |
| [`pyarrow`](https://github.com/apache/arrow) | Apache-2.0 | The tables of data that the two libraries write. |

## How to regenerate the fixtures

```sh
python3 -m venv /tmp/lakefix
/tmp/lakefix/bin/pip install "pyiceberg[pyarrow,sql-sqlite]" deltalake
/tmp/lakefix/bin/python protocols/toolbox/test/fixtures/lake/gen_lake.py
```

The script writes the files of the fixtures, `fixtures.json`, and
`expectations.json`. It needs the packages `pyiceberg`, `deltalake`, and
`pyarrow`; the catalog of the table of Iceberg is a SQLite database that the
script writes under `/tmp/protocoldev-lake-fixtures`.

# Apache Parquet fixtures

The fixtures are real Parquet files that were written with
[pyarrow](https://github.com/apache/arrow) 21.0.0 (Apache License 2.0), so the
footer that the inspector parses is produced by a reference implementation of
the format.

| Fixture | Content |
| --- | --- |
| `basic-snappy.parquet` | Four columns (`INT64`, `BYTE_ARRAY`, `DOUBLE`, `BOOLEAN`) with the Snappy compression and the statistics. |
| `basic-uncompressed.parquet` | The same table without a compression codec. |
| `basic-zstd.parquet` | The same table with the ZSTD compression. |
| `basic-dictionary.parquet` | The same table with the dictionary encoding. |
| `row-groups.parquet` | The same table split into three row groups of two, two, and one row. |
| `nested.parquet` | A nested schema with a struct, a list of strings, and a decimal column. |

`expectations.json` holds the row counts, the row group sizes, the codecs, and
the encodings that pyarrow reports for every file. The test suite compares the
inspector against that file, so a change in the reader cannot pass unnoticed.

## Regenerating the fixtures

```sh
pip install pyarrow==21.0.0
python3 gen_parquet.py
```

The script writes the Parquet files and the expectations into this directory.

## Expected results

| Fixture | Expected result |
| --- | --- |
| `basic-snappy.parquet` | Version 2, five rows, one row group with four columns, the codec `SNAPPY`, the encodings `PLAIN`, `RLE`, and `RLE_DICTIONARY`, and the statistics of the `name` column from `alpha` to `gamma`. |
| `basic-uncompressed.parquet` | The codec `UNCOMPRESSED`. |
| `basic-zstd.parquet` | The codec `ZSTD`. |
| `row-groups.parquet` | Three row groups with two, two, and one row. |
| `nested.parquet` | The column paths `event.id`, `event.tags.list.element`, `event.meta.host`, and `amount`; the decimal column keeps the raw bytes of its statistics because they are not printable text. |

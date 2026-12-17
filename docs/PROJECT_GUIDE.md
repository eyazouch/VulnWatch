# VulnWatch, explained simply

This guide explains what VulnWatch does, how data moves through it, what the
lakehouse layers mean, and what each demo shows.

## 1. What is VulnWatch?

VulnWatch is a small cybersecurity data platform. It gathers information about
software vulnerabilities from three public sources:

- **CVE List**: descriptions and details about vulnerabilities.
- **EPSS**: the estimated chance that a vulnerability will be exploited in the
  next 30 days.
- **CISA KEV**: vulnerabilities that are known to have been exploited.

It combines these sources to help answer questions such as **“Which fixes
should we do first?”** The final tables include a daily priority score and
priority levels from P1 to P4.

The project stores its tables in **Delta Lake format** on SeaweedFS object
storage. DuckDB is used to query and transform the data. The pipeline is
implemented in Python.

## 2. How data moves through the project

The full path is:

```text
Public sources
    ↓
Landing: downloaded source files on disk
    ↓
Bronze: source data loaded into Delta tables
    ↓
Silver: cleaned, checked, and organized data
    ↓
Gold: results prepared for decisions and analysis
```

### Step 1: Sources and landing

The input is not all in the same format:

- CVE records are nested JSON documents.
- EPSS arrives as daily compressed CSV files.
- KEV arrives as a JSON catalogue.

The pipeline downloads these files into `data/landing/`. It keeps the original
files there and records information such as the source, checksum, and number of
records in manifests. CVE records are filtered by publication date during
landing; the project keeps records published since 2023.

Landing is a staging area, not one of the Bronze/Silver/Gold table layers.

### Step 2: Bronze — keep and standardize the source data

Bronze tables are under `bronze.*` in the lakehouse. Their names start with
`raw_`:

- `raw_cve`
- `raw_epss`
- `raw_kev`

The pipeline reads each landed unit as a batch and writes it as a Delta
transaction. It standardizes field names and types where appropriate, and adds
technical columns such as:

- `_batch_id`: which batch the row came from;
- `_source_file`: which landed file it came from;
- `_ingested_at`: when it was loaded.

Bronze is still close to the source. For CVE, it keeps the complete original
JSON record in `record_json`, alongside some extracted fields. This is useful
because CVE documents are nested and do not all contain exactly the same
fields.

### Step 3: Silver — check and organize the data

Silver tables are under `silver.*`. This is where the project turns source
records into cleaner, more useful datasets.

Examples of Silver work:

- Expand CVE JSON into separate tables for CVE summaries, CVSS measurements,
  affected products, and CWE weakness types.
- Keep the latest version of a corrected CVE using a `MERGE` keyed by
  `cve_id`.
- Store EPSS as one score per CVE per day.
- Clean and enrich KEV records.
- Normalize vendor names and create vendor and CWE reference tables.
- Calculate useful fields such as CVSS severity, EPSS risk band, and whether a
  CVE is known to be used by ransomware.

Configured quality rules check the data. Invalid rows can be put in
`silver.quarantine`, with the failed rule recorded. A blocking rule can stop a
batch from being accepted.

### Step 4: Gold — prepare answers to business questions

Gold tables are under `gold.*`. They combine and summarize Silver data for
analysis:

- `patch_priority`: what to fix first for each day;
- `vendor_risk`: risk grouped by vendor and day;
- `cve_trend_monthly`: monthly vulnerability trends;
- `epss_drift`: notable changes in EPSS scores.

The priority score is calculated as:

```text
100 × (CVSS score / 10) × probability of exploitation

probability = 1 when the CVE is in KEV; otherwise use that day's EPSS score
```

The Gold logic then assigns a priority level (P1–P4) using the configured
thresholds. Gold is designed to answer questions; it is not the place where the
original source records are kept.

## 3. Does the lakehouse manage multiple data schemas?

**Yes.** VulnWatch has multiple schemas, in two useful senses:

1. **Different tables have different schemas.** For example, an EPSS score
   table has score-related columns, while a CVE product table has vendor and
   product columns. Bronze, Silver, Gold, and metadata tables also serve
   different purposes and therefore have different columns.
2. **A source's schema can change over time.** The pipeline supports this
   instead of assuming every historical file has identical columns.

One real example is EPSS:

- The 2021 file did not have a `percentile` column.
- The 2022 file added `percentile`, along with model/date information.
- Bronze accepts those new columns using schema merging. The old 2021 rows
  remain readable, with `NULL` for `percentile`.

Here, `NULL` means **“this value was not provided / is unknown,”** not zero.
Treating a missing percentile as zero would incorrectly say those records were
at the very bottom of the percentile scale.

There are other examples too: CVE records use format versions 5.0, 5.1, and
5.2, and the KEV source can add fields. The catalogue helps document the
columns that are present.

So the project does not force all sources into one giant, identical schema. It
keeps source-appropriate tables, allows supported schema changes, and shapes
the data into more consistent tables in Silver.

## 4. Data lake vs. data warehouse vs. data lakehouse

| Type | Simple explanation | Strength | Common challenge |
|---|---|---|---|
| **Data lake** | A place to keep lots of data in its original or varied formats, such as JSON and CSV files. | Flexible and good for retaining raw data. | Data can be hard to query consistently if it is not organized and governed. |
| **Data warehouse** | A structured store of cleaned tables prepared for reporting and analysis. | Consistent tables and convenient business queries. | Raw or changing data may need significant preparation before it fits the warehouse structure. |
| **Data lakehouse** | A data lake foundation with table management and reliability features commonly associated with warehouses. | Can keep varied data while also providing managed tables, SQL analysis, history, and reliable writes. | It still needs careful data modeling, quality checks, and governance. |

In this project, the landing files are the raw-file staging area. The Delta
tables in Bronze, Silver, and Gold provide managed table layers on object
storage. Delta features used by the project include transaction history,
schema evolution, `MERGE`, time travel, constraints, and optimization.

## 5. What operations happen between the layers?

In short:

| Transition | Main operations |
|---|---|
| Source → Landing | Download files, preserve them, filter CVEs by publication date, write manifests and checksums. |
| Landing → Bronze | Read files, parse records, normalize selected names and types, add batch/source/time columns, write Delta batches, accept compatible new columns. |
| Bronze → Silver | Flatten nested JSON, deduplicate, validate quality, quarantine bad rows, derive fields, normalize reference data, and `MERGE` corrections. |
| Silver → Gold | Join sources, calculate scores and tiers, aggregate trends and vendor risk, and write or replace only the required partitions. |

The pipeline is designed to be **incremental**: already processed batches and
unchanged Gold partitions are generally skipped. This avoids repeating all work
when only new source data has arrived.

## 6. What the six demos show

Run one demo with `python pipeline.py demo <number>`. The project README also
documents them in [`demos/README.md`](../demos/README.md).

1. **Schema evolution** (`01_schema_evolution.py`): shows a new EPSS column
   appearing without rewriting the older batch, and why missing values should
   stay `NULL`.
2. **MERGE and time travel** (`02_merge_time_travel.py`): applies a CVE update
   and compares the table before and after the update.
3. **GDPR erasure** (`03_gdpr_erasure.py`): removes a person's name from the
   affected data and demonstrates that old Delta versions can retain readable
   history until `VACUUM` removes obsolete files.
4. **Atomicity and constraints** (`04_check_atomicity.py`): demonstrates that a
   Gold write that violates a constraint is rejected without replacing the
   existing partition.
5. **History and lineage** (`05_history.py`): explores Delta operation history
   and traces table data back to its source.
6. **Optimization** (`06_optimize_zorder.py`): demonstrates file compaction
   and Z-ordering to improve selected queries.

**Important:** run demo 3 last if running all demos. Its `VACUUM` removes
obsolete files, so the earlier versions used by the other history/time-travel
demos may no longer be available.

To run all six in the safe order:

```powershell
python pipeline.py demo 0
```

## 7. Useful commands

```powershell
python pipeline.py check       # check required versions and storage
python pipeline.py run         # run landing, Bronze, Silver, Gold, and catalogue
python pipeline.py tables      # list Delta tables and their versions
python pipeline.py analyses   # run the analysis scenarios on Gold
python -m pytest               # run tests
```

For more detailed setup and measured results, see the [main README](../README.md).

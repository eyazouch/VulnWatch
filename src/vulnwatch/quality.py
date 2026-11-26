"""Moteur de règles qualité (config/quality_rules.toml).

Pour un lot et une table silver, chaque règle est une condition SQL que la ligne DOIT
respecter. Une condition fausse OU indéterminée (NULL) est une violation.

- Toute ligne en violation part en quarantaine (silver.quarantine), avec la règle violée
  et la ligne complète en JSON.
- Règle « block » : si son taux de violation dépasse le seuil, le LOT ENTIER est refusé
  (rien n'est écrit en silver pour ce lot).
- Chaque règle évaluée laisse une ligne dans meta.quality_log (taux de rejet, décision).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

import pyarrow as pa

from vulnwatch import lake
from vulnwatch.meta.lineage import RUN_ID
from vulnwatch.settings import Settings, get_settings

QUARANTINE_SCHEMA = pa.schema([
    ("source_table", pa.string()),
    ("batch_id", pa.string()),
    ("rule_name", pa.string()),
    ("severity", pa.string()),
    ("record_key", pa.string()),
    ("payload", pa.string()),
    ("quarantined_at", pa.timestamp("us", tz="UTC")),
])

QUALITY_LOG_SCHEMA = pa.schema([
    ("run_id", pa.string()),
    ("batch_id", pa.string()),
    ("table_name", pa.string()),
    ("rule_name", pa.string()),
    ("severity", pa.string()),
    ("rows_checked", pa.int64()),
    ("rows_failed", pa.int64()),
    ("fail_rate_pct", pa.float64()),
    ("threshold_pct", pa.float64()),
    ("outcome", pa.string()),          # pass | quarantined | blocked
    ("checked_at", pa.timestamp("us", tz="UTC")),
])


@dataclass(frozen=True)
class Rule:
    name: str
    table: str
    severity: str           # block | warn
    check: str              # condition SQL DuckDB
    description: str = ""
    threshold_pct: float = 5.0


def load_rules(settings: Settings | None = None) -> list[Rule]:
    cfg = (settings or get_settings()).quality
    default = float(cfg.get("defaults", {}).get("block_threshold_pct", 5.0))
    rules = [Rule(name=r["name"], table=r["table"], severity=r.get("severity", "warn"),
                  check=r["check"], description=r.get("description", ""),
                  threshold_pct=float(r.get("block_threshold_pct", default)))
             for r in cfg.get("rule", [])]
    names = [r.name for r in rules]
    if len(names) != len(set(names)):
        raise ValueError("quality_rules.toml : deux règles portent le même nom")
    bad = [r.name for r in rules if r.severity not in ("block", "warn")]
    if bad:
        raise ValueError(f"quality_rules.toml : gravité inconnue pour {bad}")
    return rules


@dataclass
class Outcome:
    clean: pa.Table
    quarantine: pa.Table
    log: list[dict] = field(default_factory=list)
    blocked: bool = False
    failed_keys: set[str] = field(default_factory=set)

    @property
    def rows_quarantined(self) -> int:
        return len(self.failed_keys)


def evaluate(con, table_name: str, data: pa.Table, batch_id: str, key_col: str = "cve_id",
             settings: Settings | None = None) -> Outcome:
    """Applique les règles de `table_name` aux lignes `data` (dans DuckDB)."""
    rules = [r for r in load_rules(settings) if r.table == table_name]
    now = datetime.now(timezone.utc)
    if not rules or data.num_rows == 0:
        return Outcome(clean=data, quarantine=QUARANTINE_SCHEMA.empty_table())

    con.register("__q_in", data)
    con.execute("CREATE OR REPLACE TEMP TABLE __q AS "
                "SELECT row_number() OVER () AS _row_in_batch, * FROM __q_in")
    con.unregister("__q_in")
    flags = ", ".join(f'NOT coalesce(({r.check}), false) AS "__f{i}"' for i, r in enumerate(rules))
    con.execute(f"CREATE OR REPLACE TEMP TABLE __qf AS SELECT _row_in_batch, {flags} FROM __q")

    total = data.num_rows
    log, blocked = [], False
    for i, r in enumerate(rules):
        failed = con.execute(f'SELECT count(*) FROM __qf WHERE "__f{i}"').fetchall()[0][0]
        rate = 100.0 * failed / total
        if r.severity == "block" and rate > r.threshold_pct:
            outcome, blocked = "blocked", True
        else:
            outcome = "quarantined" if failed else "pass"
        log.append({"run_id": RUN_ID, "batch_id": batch_id, "table_name": table_name,
                    "rule_name": r.name, "severity": r.severity, "rows_checked": total,
                    "rows_failed": failed, "fail_rate_pct": round(rate, 4),
                    "threshold_pct": r.threshold_pct if r.severity == "block" else None,
                    "outcome": outcome, "checked_at": now})

    any_fail = " OR ".join(f'f."__f{i}"' for i in range(len(rules)))
    union = " UNION ALL ".join(
        f"""SELECT '{table_name}' AS source_table, '{batch_id}' AS batch_id,
                   '{r.name}' AS rule_name, '{r.severity}' AS severity,
                   CAST(q.{key_col} AS VARCHAR) AS record_key, CAST(to_json(q) AS VARCHAR) AS payload,
                   TIMESTAMPTZ '{now.isoformat()}' AS quarantined_at
            FROM __q q JOIN __qf f USING (_row_in_batch) WHERE f."__f{i}" """
        for i, r in enumerate(rules))
    quarantine = con.sql(union).to_arrow_table().cast(QUARANTINE_SCHEMA)
    failed_keys = set(quarantine.column("record_key").to_pylist())
    clean = con.sql(
        f"SELECT q.* EXCLUDE (_row_in_batch) FROM __q q JOIN __qf f USING (_row_in_batch) "
        f"WHERE NOT ({any_fail}) ORDER BY q._row_in_batch").to_arrow_table()
    con.execute("DROP TABLE __q; DROP TABLE __qf")
    return Outcome(clean=clean, quarantine=quarantine, log=log, blocked=blocked,
                   failed_keys=failed_keys)


def write_outcome(outcomes: list[Outcome], settings: Settings | None = None) -> None:
    """Ajoute quarantaine et journal qualité (même si le lot est bloqué : c'est la preuve)."""
    s = settings or get_settings()
    quarantine = [o.quarantine for o in outcomes if o.quarantine.num_rows]
    if quarantine:
        lake.append_rows(lake.table_uri("silver", "quarantine", s), pa.concat_tables(quarantine), s,
                         partition_by=["source_table"])
    rows = [row for o in outcomes for row in o.log]
    if rows:
        lake.append_rows(lake.table_uri("meta", "quality_log", s),
                         pa.Table.from_pylist(rows, schema=QUALITY_LOG_SCHEMA), s)

"""Delta table input and output for the ATDE detection jobs.

On Databricks (DATABRICKS_RUNTIME_VERSION is set) tables are Unity Catalog tables <catalog>.<schema>.<name> written with the Delta Lake Spark
connector (saveAsTable, DeltaTable.merge). Anywhere else (the training sandbox, a laptop, CI) the same calls write real Delta tables under a local
lake root with delta-rs (the deltalake package): same transaction log, same versions, same MERGE semantics; Spark does the computation.
"""
import os

IS_DATABRICKS = "DATABRICKS_RUNTIME_VERSION" in os.environ


class Lake:
    def __init__(self, spark, catalog="atde_lab", schema="atde_m8", local_root=None):
        self.spark, self.catalog, self.schema = spark, catalog, schema
        self.local_root = local_root or os.environ.get("ATDE_LAKE_ROOT", "/tmp/atde_lake")

    def name(self, table):
        return f"{self.catalog}.{self.schema}.{table}"

    def path(self, table):
        return os.path.join(self.local_root, self.schema, table)

    def read(self, table):
        if IS_DATABRICKS:
            return self.spark.table(self.name(table))
        from deltalake import DeltaTable
        return self.spark.createDataFrame(DeltaTable(self.path(table)).to_pyarrow_table())

    def exists(self, table):
        if IS_DATABRICKS:
            return self.spark.catalog.tableExists(self.name(table))
        return os.path.isdir(os.path.join(self.path(table), "_delta_log"))

    def write(self, df, table, mode="overwrite"):
        if IS_DATABRICKS:
            df.write.format("delta").mode(mode).option("overwriteSchema", "true").saveAsTable(self.name(table))
            return
        from deltalake import write_deltalake
        write_deltalake(self.path(table), df.toArrow(), mode=mode, schema_mode="overwrite" if mode == "overwrite" else None)

    def merge(self, df, table, keys):
        """Idempotent upsert on keys: a re-run or an overlapping lookback never duplicates a row."""
        if not self.exists(table):
            self.write(df, table)
            return
        cond = " AND ".join(f"t.{k} = s.{k}" for k in keys)
        if IS_DATABRICKS:
            from delta.tables import DeltaTable
            (DeltaTable.forName(self.spark, self.name(table)).alias("t").merge(df.alias("s"), cond)
             .whenMatchedUpdateAll().whenNotMatchedInsertAll().execute())
            return
        from deltalake import DeltaTable
        (DeltaTable(self.path(table)).merge(source=df.toArrow(), predicate=cond, source_alias="s", target_alias="t")
         .when_matched_update_all().when_not_matched_insert_all().execute())

    def version(self, table):
        if IS_DATABRICKS:
            from delta.tables import DeltaTable
            return DeltaTable.forName(self.spark, self.name(table)).history(1).collect()[0]["version"]
        from deltalake import DeltaTable
        return DeltaTable(self.path(table)).version()

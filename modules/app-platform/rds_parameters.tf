# Logging settings for PostgreSQL. aws_db_instance.this uses this parameter group.
# Connection and DDL logs reach CloudWatch Logs through enabled_cloudwatch_logs_exports.
# Statement text is not logged for every query: log_statement = "ddl" and only slow queries.
resource "aws_db_parameter_group" "this" {
  name        = "${var.name_prefix}-postgres-params"
  family      = "postgres${split(".", var.db_engine_version)[0]}"
  description = "Logging settings for the Aegis PostgreSQL instance."

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }

  parameter {
    name  = "log_connections"
    value = "1"
  }

  parameter {
    name  = "log_disconnections"
    value = "1"
  }

  parameter {
    name  = "log_statement"
    value = "ddl"
  }

  parameter {
    name  = "log_min_duration_statement"
    value = "1000"
  }

  tags = local.common_tags
}

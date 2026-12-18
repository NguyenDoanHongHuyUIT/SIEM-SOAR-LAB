# Single-table design, see src/lambdas/siemsoar/storage/store.py for the item layout.
resource "aws_dynamodb_table" "cases" {
  name             = "${var.name_prefix}-cases"
  billing_mode     = "PAY_PER_REQUEST"
  stream_enabled   = true
  stream_view_type = "KEYS_ONLY"
  hash_key         = "pk"
  range_key        = "sk"

  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }
  attribute {
    name = "resource_id"
    type = "S"
  }
  attribute {
    name = "status"
    type = "S"
  }
  attribute {
    name = "created_at"
    type = "S"
  }

  global_secondary_index {
    name            = "resource-index"
    hash_key        = "resource_id"
    range_key       = "created_at"
    projection_type = "ALL"
  }

  global_secondary_index {
    name            = "status-index"
    hash_key        = "status"
    range_key       = "created_at"
    projection_type = "ALL"
  }

  point_in_time_recovery {
    enabled = true
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  server_side_encryption {
    enabled = true
  }

  tags = { Zone = "security" }
}

# Only the dedicated outbox key is routed. The handler ignores TTL removal records.
resource "aws_lambda_event_source_mapping" "dispatch" {
  event_source_arn              = aws_dynamodb_table.cases.stream_arn
  function_name                 = aws_lambda_function.fn["dispatch"].arn
  starting_position             = "TRIM_HORIZON"
  batch_size                    = 1
  maximum_retry_attempts        = 5
  maximum_record_age_in_seconds = 3600

  filter_criteria {
    filter {
      pattern = jsonencode({ dynamodb = { Keys = { sk = { S = ["DISPATCH"] } } } })
    }
  }

  destination_config {
    on_failure {
      destination_arn = aws_sqs_queue.ingest_dlq.arn
    }
  }
}

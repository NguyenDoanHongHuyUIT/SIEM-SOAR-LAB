# One deployment package, many handlers. Each function gets its own least-privilege role.
data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = "${path.module}/../../../src/lambdas"
  output_path = "${path.module}/.build/lambdas.zip"
  excludes    = ["**/__pycache__/**", "**/*.pyc", ".gitkeep"]
}

locals {
  sfn_name = "${var.name_prefix}-case-workflow"
  # constructed (not referenced) so Lambda env <-> state machine definition has no dependency cycle
  sfn_arn  = "arn:aws:states:${local.region}:${local.account_id}:stateMachine:${local.sfn_name}"
  iam_arn  = "arn:aws:iam::${local.account_id}"
  ec2_arn  = "arn:aws:ec2:${local.region}:${local.account_id}"
  ssm_arn  = "arn:aws:ssm:${local.region}:${local.account_id}:parameter/${var.name_prefix}/slack/*"
  lab_role = "${local.iam_arn}:role/${var.name_prefix}-lab-*"

  zone_condition = {
    test     = "StringEquals"
    variable = "aws:ResourceTag/siemsoar:zone"
    values   = ["workload"]
  }

  table_arns = [aws_dynamodb_table.cases.arn, "${aws_dynamodb_table.cases.arn}/index/*"]

  # Limit item operations to the partition families used by each handler.
  ddb_scope = {
    for purpose, keys in {
      cases     = ["CASE#*"]
      ingest    = ["ALERT#*", "DEDUP#*", "CASE#*", "DISPATCH#*"]
      dispatch  = ["DISPATCH#*"]
      preflight = ["CASE#*", "BREAKER#isolation"]
      cleanup   = ["ALERT#*", "DEDUP#*"]
      } : purpose => [
      { test = "ForAllValues:StringLike", variable = "dynamodb:LeadingKeys", values = keys },
      { test = "Null", variable = "dynamodb:LeadingKeys", values = ["false"] }
    ]
  }

  st = {
    ddb = {
      actions    = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"]
      resources  = [aws_dynamodb_table.cases.arn]
      conditions = local.ddb_scope.cases
    }
    ddb_delete = {
      actions    = ["dynamodb:DeleteItem"]
      resources  = [aws_dynamodb_table.cases.arn]
      conditions = local.ddb_scope.cleanup
    }
    ddb_query = { actions = ["dynamodb:Query"], resources = local.table_arns }
    sns       = { actions = ["sns:Publish"], resources = [aws_sns_topic.notify.arn] }
    ssm       = { actions = ["ssm:GetParameter"], resources = [local.ssm_arn] }
    kms_ssm = {
      actions   = ["kms:Decrypt"]
      resources = ["*"]
      conditions = [{
        test     = "StringEquals"
        variable = "kms:ViaService"
        values   = ["ssm.${local.region}.amazonaws.com"]
      }]
    }
    s3_raw = { actions = ["s3:PutObject"], resources = ["${aws_s3_bucket.evidence.arn}/raw/*"] }
    s3_case_rw = {
      actions   = ["s3:PutObject", "s3:GetObject"]
      resources = ["${aws_s3_bucket.evidence.arn}/cases/*"]
    }
    s3_case_ro  = { actions = ["s3:GetObject"], resources = ["${aws_s3_bucket.evidence.arn}/cases/*"] }
    s3_list     = { actions = ["s3:ListBucket"], resources = [aws_s3_bucket.evidence.arn] }
    ec2_read    = { actions = ["ec2:DescribeInstances"], resources = ["*"] }
    ec2_sg_read = { actions = ["ec2:DescribeSecurityGroups"], resources = ["*"] }
    # verification of the evidence snapshots (DescribeSnapshots has no resource-level permissions)
    ec2_snapshot_read = { actions = ["ec2:DescribeSnapshots"], resources = ["*"] }
    # mutating EC2 actions only on instances in the workload zone (tag), never on security-zone assets,
    # and each handler gets only the verbs it uses
    ec2_modify_instance = {
      actions    = ["ec2:ModifyInstanceAttribute"]
      resources  = ["${local.ec2_arn}:instance/*"]
      conditions = [local.zone_condition]
    }
    ec2_contain_instance = {
      actions    = ["ec2:CreateTags"] # StopInstances moved to the state machine role (SDK integration)
      resources  = ["${local.ec2_arn}:instance/*"]
      conditions = [local.zone_condition]
    }
    ec2_restore_instance = {
      actions    = ["ec2:StartInstances", "ec2:DeleteTags"]
      resources  = ["${local.ec2_arn}:instance/*"]
      conditions = [local.zone_condition]
    }
    ec2_sg_attach = {
      actions   = ["ec2:ModifyInstanceAttribute"]
      resources = ["${local.ec2_arn}:security-group/*", "${local.ec2_arn}:network-interface/*"]
    }
    # Secondary ENIs are changed with their own API call (ModifyInstanceAttribute only reaches the primary one). AWS
    # offers no instance-tag condition for ModifyNetworkInterfaceAttribute on a network-interface, so the zone check is
    # enforced by the preflight handler (instance tag) and IAM is limited to ENIs of this account/region.
    ec2_modify_eni = {
      actions   = ["ec2:ModifyNetworkInterfaceAttribute"]
      resources = ["${local.ec2_arn}:network-interface/*", "${local.ec2_arn}:security-group/*"]
    }
    ec2_sg_create_vpc = { actions = ["ec2:CreateSecurityGroup"], resources = ["${local.ec2_arn}:vpc/*"] }
    ec2_sg_create = {
      actions   = ["ec2:CreateSecurityGroup"]
      resources = ["${local.ec2_arn}:security-group/*"]
      conditions = [{
        test     = "StringEquals"
        variable = "aws:RequestTag/ManagedBy"
        values   = ["siemsoar"]
      }]
    }
    ec2_sg_tag = {
      actions   = ["ec2:CreateTags"]
      resources = ["${local.ec2_arn}:security-group/*"]
      conditions = [{
        test     = "StringEquals"
        variable = "ec2:CreateAction"
        values   = ["CreateSecurityGroup"]
      }]
    }
    ec2_sg_revoke_egress = {
      actions   = ["ec2:RevokeSecurityGroupEgress"]
      resources = ["${local.ec2_arn}:security-group/*"]
      conditions = [{
        test     = "StringEquals"
        variable = "aws:ResourceTag/ManagedBy"
        values   = ["siemsoar"]
      }]
    }
    ec2_snapshot = {
      actions   = ["ec2:CreateSnapshot", "ec2:CreateTags"]
      resources = ["${local.ec2_arn}:volume/*", "arn:aws:ec2:${local.region}::snapshot/*"]
    }
    iam_user_read = {
      actions   = ["iam:ListAccessKeys", "iam:ListUserTags"]
      resources = ["${local.iam_arn}:user/${var.iam_target_prefix}*"]
    }
    iam_user_policy_read = {
      actions   = ["iam:GetUserPolicy"] # is the session revocation in place: containment, restore and fail-safe only
      resources = ["${local.iam_arn}:user/${var.iam_target_prefix}*"]
    }
    iam_user_contain = {
      actions   = ["iam:PutUserPolicy"] # UpdateAccessKey moved to the state machine role (SDK integration)
      resources = ["${local.iam_arn}:user/${var.iam_target_prefix}*"]
    }
    iam_user_restore = {
      actions   = ["iam:UpdateAccessKey", "iam:DeleteUserPolicy", "iam:CreateAccessKey", "iam:DeleteAccessKey"]
      resources = ["${local.iam_arn}:user/${var.iam_target_prefix}*"]
    }
    iam_role_contain = { actions = ["iam:PutRolePolicy"], resources = [local.lab_role] }
    iam_role_read    = { actions = ["iam:GetRolePolicy"], resources = [local.lab_role] }
    iam_role_restore = { actions = ["iam:DeleteRolePolicy", "iam:GetRolePolicy"], resources = [local.lab_role] }
    iam_profile_read = {
      actions   = ["iam:GetInstanceProfile"]
      resources = ["${local.iam_arn}:instance-profile/${var.name_prefix}-lab-*"]
    }
    secrets_rotate = {
      actions   = ["secretsmanager:CreateSecret", "secretsmanager:PutSecretValue", "secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
      resources = ["arn:aws:secretsmanager:${local.region}:${local.account_id}:secret:/${var.name_prefix}/rotated-keys/*"]
    }
    sfn_start = { actions = ["states:StartExecution"], resources = [local.sfn_arn] }
    sfn_task  = { actions = ["states:SendTaskSuccess"], resources = ["*"] }
    # the Slack callback replaces the card in a second invocation of itself, after it has answered Slack
    slack_interact_self = {
      actions   = ["lambda:InvokeFunction"]
      resources = ["arn:aws:lambda:${local.region}:${local.account_id}:function:${var.name_prefix}-slack_interact"]
    }
  }

  functions = {
    ingest = {
      timeout = 30, memory = 256
      statements = [
        merge(local.st.ddb, { conditions = local.ddb_scope.ingest }), local.st.ddb_delete, local.st.s3_raw, local.st.sfn_start,
        { actions = ["sqs:SendMessage"], resources = [aws_sqs_queue.ingest_dlq.arn] }
      ]
    }
    dispatch = {
      timeout = 30, memory = 256
      statements = [
        local.st.sfn_start,
        { actions = ["states:DescribeExecution"], resources = ["arn:aws:states:${local.region}:${local.account_id}:execution:${local.sfn_name}:C-*"] },
        { actions = ["dynamodb:GetItem"], resources = [aws_dynamodb_table.cases.arn], conditions = local.ddb_scope.dispatch },
        { actions = ["dynamodb:GetItem", "dynamodb:UpdateItem"], resources = [aws_dynamodb_table.cases.arn], conditions = local.ddb_scope.cases },
        { actions = ["dynamodb:DescribeStream", "dynamodb:GetRecords", "dynamodb:GetShardIterator", "dynamodb:ListStreams"], resources = [aws_dynamodb_table.cases.stream_arn] },
        { actions = ["sqs:SendMessage"], resources = [aws_sqs_queue.ingest_dlq.arn] }
      ]
    }
    enrich = {
      timeout = 30, memory = 256
      statements = [
        local.st.ddb, local.st.ec2_read, local.st.iam_user_read,
        { actions = ["s3:GetObject"], resources = ["${aws_s3_bucket.evidence.arn}/context/v1/*"] },
        { actions = ["dynamodb:Query"], resources = ["${aws_dynamodb_table.cases.arn}/index/resource-index"] },
        {
          actions   = ["cloudtrail:LookupEvents"]
          resources = ["*"]
          conditions = [
            { test = "StringEquals", variable = "aws:RequestedRegion", values = [local.region] }
          ]
        }
      ]
    }
    notify = {
      timeout    = 20, memory = 256
      statements = [local.st.ddb, local.st.sns, local.st.ssm, local.st.kms_ssm]
    }
    slack_interact = {
      timeout    = 10, memory = 256
      statements = [local.st.ddb, local.st.ssm, local.st.kms_ssm, local.st.sfn_task, local.st.slack_interact_self]
    }
    preflight = {
      timeout    = 30, memory = 256
      statements = [merge(local.st.ddb, { conditions = local.ddb_scope.preflight }), local.st.ec2_read, local.st.ec2_modify_instance, local.st.ec2_sg_attach, local.st.ec2_modify_eni, local.st.iam_user_read]
    }
    save_state = {
      timeout = 30, memory = 256
      statements = [
        local.st.ddb, local.st.s3_case_rw, local.st.s3_list, local.st.ec2_read, local.st.iam_user_read,
        local.st.iam_profile_read,
      ]
    }
    contain = {
      timeout = 60, memory = 256
      statements = [
        local.st.ddb, local.st.s3_case_ro, local.st.s3_list, local.st.ec2_read, local.st.ec2_sg_read,
        local.st.ec2_modify_instance, local.st.ec2_contain_instance, local.st.ec2_sg_attach, local.st.ec2_modify_eni,
        local.st.ec2_sg_create_vpc, local.st.ec2_sg_create, local.st.ec2_sg_tag, local.st.ec2_sg_revoke_egress,
        local.st.ec2_snapshot, local.st.ec2_snapshot_read, local.st.iam_user_read, local.st.iam_user_policy_read,
        local.st.iam_user_contain, local.st.iam_role_contain, local.st.iam_role_read,
      ]
    }
    restore = {
      timeout = 60, memory = 256
      statements = [
        local.st.ddb, local.st.ddb_query, local.st.s3_case_ro, local.st.s3_list, local.st.ec2_read,
        local.st.ec2_modify_instance, local.st.ec2_restore_instance, local.st.ec2_sg_attach, local.st.ec2_modify_eni,
        local.st.iam_user_read, local.st.iam_user_policy_read,
        local.st.iam_user_restore, local.st.iam_role_restore, local.st.secrets_rotate,
      ]
    }
    case_ops = {
      timeout = 60, memory = 256 # the fail-safe reads EC2/IAM before it alerts, for at most case_ops.OBSERVE_SECONDS
      # read-only: the fail-safe reports the containment actually in place, looked up on the resource
      statements = [
        local.st.ddb, local.st.ddb_query, local.st.sns, local.st.ssm, local.st.kms_ssm, local.st.s3_case_ro,
        local.st.ec2_read, local.st.ec2_sg_read, local.st.iam_user_read, local.st.iam_user_policy_read,
        local.st.iam_role_read,
      ]
    }
  }

  assist_only = true
  common_env = {
    CASES_TABLE              = aws_dynamodb_table.cases.name
    EVIDENCE_BUCKET          = aws_s3_bucket.evidence.bucket
    NOTIFY_TOPIC_ARN         = aws_sns_topic.notify.arn
    STATE_MACHINE_ARN        = local.sfn_arn
    NAME_PREFIX              = var.name_prefix
    DEDUP_WINDOW_SECONDS     = tostring(var.dedup_window_seconds)
    APPROVAL_TIMEOUT_SECONDS = tostring(var.approval_timeout_seconds)
    RESTORE_TIMEOUT_SECONDS  = tostring(var.restore_timeout_seconds)
    BREAKER_LIMIT            = tostring(var.breaker_limit)
    BREAKER_WINDOW_SECONDS   = tostring(var.breaker_window_seconds)
    DRY_RUN                  = tostring(var.dry_run)
    RESPONSE_MODE            = local.assist_only ? "assist_only" : "reviewed_execution"
    IAM_TARGET_PREFIX        = var.iam_target_prefix
    SLACK_CHANNEL            = var.slack_channel
    LAB_FAULTS_ENABLED       = tostring(var.enable_fault_injection)
    FAULT_INJECT             = ""
  }
}

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_cloudwatch_log_group" "fn" {
  for_each          = local.functions
  name              = "/aws/lambda/${var.name_prefix}-${each.key}"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role" "fn" {
  for_each           = local.functions
  name               = "${var.name_prefix}-fn-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

data "aws_iam_policy_document" "fn" {
  for_each = local.functions

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.fn[each.key].arn}:*"]
  }

  dynamic "statement" {
    for_each = {
      for i, s in each.value.statements : tostring(i) => merge({ conditions = [] }, s)
      if each.key != "contain" || !local.assist_only || alltrue([
        for action in s.actions : can(regex("^(ec2:Describe|iam:Get|iam:List|s3:Get|s3:List|dynamodb:)", action))
      ])
    }
    content {
      sid       = "S${statement.key}"
      actions   = statement.value.actions
      resources = statement.value.resources
      dynamic "condition" {
        for_each = statement.value.conditions
        content {
          test     = condition.value.test
          variable = condition.value.variable
          values   = condition.value.values
        }
      }
    }
  }
}

resource "aws_iam_role_policy" "fn" {
  for_each = local.functions
  name     = "least-privilege"
  role     = aws_iam_role.fn[each.key].id
  policy   = data.aws_iam_policy_document.fn[each.key].json
}

resource "aws_lambda_function" "fn" {
  for_each         = local.functions
  function_name    = "${var.name_prefix}-${each.key}"
  role             = aws_iam_role.fn[each.key].arn
  runtime          = "python3.12"
  architectures    = ["arm64"]
  handler          = "handlers.${each.key}.handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = each.value.timeout
  memory_size      = each.value.memory

  # EventBridge handles invocation failures separately. Retain the original event after async processing fails.
  dynamic "dead_letter_config" {
    for_each = each.key == "ingest" ? [aws_sqs_queue.ingest_dlq.arn] : []
    content {
      target_arn = dead_letter_config.value
    }
  }

  environment {
    variables = local.common_env
  }

  # Native structured logs: the runtime emits JSON for plain `logging` calls (extra={...} becomes fields)
  logging_config {
    log_format            = "JSON"
    application_log_level = "INFO"
    system_log_level      = "WARN"
    log_group             = aws_cloudwatch_log_group.fn[each.key].name
  }

  depends_on = [aws_cloudwatch_log_group.fn, aws_iam_role_policy.fn]
  tags       = { Zone = "security" }
}

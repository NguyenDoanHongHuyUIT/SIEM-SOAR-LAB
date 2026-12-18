data "aws_iam_policy_document" "ec2_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

locals {
  account_id = data.aws_caller_identity.me.account_id
  region     = data.aws_region.current.region
}

data "aws_caller_identity" "me" {}
data "aws_region" "current" {}

# AmazonSSMManagedInstanceCore allows parameter reads. Neither EC2 role needs to read project parameters.
data "aws_iam_policy_document" "protect_parameters" {
  statement {
    sid       = "DenyProjectParameterReads"
    effect    = "Deny"
    actions   = ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParameterHistory"]
    resources = ["arn:aws:ssm:*:${local.account_id}:parameter/${var.name_prefix}/*"]
  }
  # Recursive parent-path reads must be blocked at the parent path too.
  statement {
    sid       = "DenyRecursiveParameterReads"
    effect    = "Deny"
    actions   = ["ssm:GetParametersByPath"]
    resources = ["*"]
  }
}

# ---- Wazuh manager
resource "aws_iam_role" "manager" {
  name               = "${var.name_prefix}-lab-manager"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json
}

resource "aws_iam_role_policy_attachment" "manager_ssm" {
  role       = aws_iam_role.manager.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "manager" {
  source_policy_documents = [data.aws_iam_policy_document.protect_parameters.json]
  statement {
    sid       = "PushActiveAlertsToEventBridge"
    actions   = ["events:PutEvents"]
    resources = [var.event_bus_arn]
  }
  statement {
    sid       = "ReadBootstrapAndRules"
    actions   = ["s3:GetObject"]
    resources = ["${var.rules_bucket_arn}/*"]
  }
  statement {
    sid       = "ListRulesBucket"
    actions   = ["s3:ListBucket"]
    resources = [var.rules_bucket_arn]
  }
  statement {
    sid       = "ReadCloudTrailArchive"
    actions   = ["s3:GetObject", "s3:ListBucket"]
    resources = [var.logs_bucket_arn, "${var.logs_bucket_arn}/*"]
  }
  statement {
    sid       = "StoreWazuhAdminPassword"
    actions   = ["ssm:PutParameter"]
    resources = ["arn:aws:ssm:${local.region}:${local.account_id}:parameter/${var.name_prefix}/wazuh/admin_password"]
  }
}

resource "aws_iam_role_policy" "manager" {
  name   = "wazuh-manager"
  role   = aws_iam_role.manager.id
  policy = data.aws_iam_policy_document.manager.json
}

resource "aws_iam_instance_profile" "manager" {
  name = aws_iam_role.manager.name
  role = aws_iam_role.manager.name
}

# ---- Lab host (Wazuh agent + Suricata). This is the SOAR "workload zone" target.
resource "aws_iam_role" "host" {
  name               = "${var.name_prefix}-lab-host"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json
}

resource "aws_iam_role_policy_attachment" "host_ssm" {
  role       = aws_iam_role.host.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "host" {
  source_policy_documents = [data.aws_iam_policy_document.protect_parameters.json]
  statement {
    actions   = ["s3:GetObject"]
    resources = ["${var.rules_bucket_arn}/*"]
  }
  statement {
    actions   = ["s3:ListBucket"]
    resources = [var.rules_bucket_arn]
  }
}

resource "aws_iam_role_policy" "host" {
  name   = "lab-host"
  role   = aws_iam_role.host.id
  policy = data.aws_iam_policy_document.host.json
}

resource "aws_iam_instance_profile" "host" {
  name = aws_iam_role.host.name
  role = aws_iam_role.host.name
}

# ---- Victim IAM user (simulation zone) for the "AWS technique" scenario. The runner creates its access key per run and
# detonates Stratus Red Team aws.defense-evasion.cloudtrail-stop with it, so the GuardDuty finding names this user's key
# (iam_key_disable path). It may only stop the trails Stratus creates for itself, never the lab's own trail.
resource "aws_iam_user" "victim" {
  name          = "${var.iam_target_prefix}victim"
  force_destroy = true
  tags          = { owner = "lab", criticality = "Low", "siemsoar:plane" = "ondemand", "siemsoar:zone" = "simulation" }
}

data "aws_iam_policy_document" "victim" {
  statement {
    sid       = "StratusCloudTrailStop"
    actions   = ["cloudtrail:StopLogging", "cloudtrail:GetTrailStatus"]
    resources = ["arn:aws:cloudtrail:${local.region}:${local.account_id}:trail/stratus-red-team-*"]
  }
  # Stratus checks "authenticated against AWS, and a region set" with ec2:DescribeAccountAttributes before detonating
  # (seen in CloudTrail: without it every victim detonation stopped at that check). Read-only, no resource-level ARN.
  statement {
    sid       = "StratusPreflight"
    actions   = ["ec2:DescribeAccountAttributes"]
    resources = ["*"]
  }
}

resource "aws_iam_user_policy" "victim" {
  name   = "stratus-detonation"
  user   = aws_iam_user.victim.name
  policy = data.aws_iam_policy_document.victim.json
}

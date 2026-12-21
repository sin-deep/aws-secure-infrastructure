"""Builders for sample `terraform show -json` plans used by the tests and the demo.

These fixtures are hand-written in the shape Terraform emits (resource_changes
with change.after). They are not output from a real `terraform plan`, and no
AWS account was involved. Account and resource IDs are fake.
"""

from __future__ import annotations

import json
from typing import Any

ACCOUNT = "111122223333"
REGION = "eu-west-1"
ALB_LOGS = "aegis-dev-111122223333-alb-logs"
TLS13 = "ELBSecurityPolicy-TLS13-1-2-2021-06"
KMS_ARN = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/1234abcd-12ab-34cd-56ef-1234567890ab"
LOG_GROUP_ARN = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:/aegis/aegis-dev/vpc-flow-logs"
BOUNDARY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/aegis-dev-permissions-boundary"
MFA_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
                "Action": "sts:AssumeRole",
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            }
        ],
    },
    separators=(",", ":"),
)
SECURE_TRANSPORT_POLICY = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }
        ],
    },
    separators=(",", ":"),
)
SCOPED_POLICY = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ReadOneSecret",
                "Effect": "Allow",
                "Action": ["secretsmanager:GetSecretValue"],
                "Resource": f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:app-AbCdEf",
            }
        ],
    },
    separators=(",", ":"),
)


def rc(
    address: str, rtype: str, values: dict[str, Any], actions: tuple[str, ...] = ("create",)
) -> dict[str, Any]:
    """One entry of resource_changes, in the shape terraform show -json uses."""
    name = address.rsplit(".", 1)[-1].split("[")[0]
    return {
        "address": address,
        "mode": "managed",
        "type": rtype,
        "name": name,
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {"actions": list(actions), "before": None, "after": values},
    }


def secure_resources() -> list[dict[str, Any]]:
    """A baseline that passes every control except two documented, waived cases."""
    net, sb, app = "module.network.", "module.security_baseline.", "module.app_platform."
    kms = "module.kms."
    rules = [
        rc(
            f"{net}aws_flow_log.this",
            "aws_flow_log",
            {
                "log_destination": LOG_GROUP_ARN,
                "log_destination_type": "cloud-watch-logs",
                "traffic_type": "ALL",
            },
        ),
        rc(
            f"{net}aws_cloudwatch_log_group.flow",
            "aws_cloudwatch_log_group",
            {
                "name": "/aegis/aegis-dev/vpc-flow-logs",
                "kms_key_id": KMS_ARN,
                "retention_in_days": 90,
            },
        ),
        rc(
            f"{net}aws_default_security_group.locked",
            "aws_default_security_group",
            {"ingress": [], "egress": []},
        ),
        rc(
            f"{net}aws_network_acl.data",
            "aws_network_acl",
            {
                "ingress": [
                    {
                        "rule_no": 100 + i,
                        "protocol": "6",
                        "from_port": 5432,
                        "to_port": 5432,
                        "cidr_block": cidr,
                        "action": "allow",
                    }
                    for i, cidr in enumerate(["10.40.16.0/20", "10.40.32.0/20", "10.40.48.0/20"])
                ]
            },
        ),
        rc(
            f"{net}aws_security_group.legacy_reporting",
            "aws_security_group",
            {
                "name": "legacy-reporting",
                "ingress": [
                    {
                        "from_port": 5432,
                        "to_port": 5432,
                        "protocol": "tcp",
                        "cidr_blocks": ["0.0.0.0/0"],
                        "ipv6_cidr_blocks": [],
                    }
                ],
            },
        ),
        rc(
            f"{app}aws_vpc_security_group_ingress_rule.alb_https",
            "aws_vpc_security_group_ingress_rule",
            {"cidr_ipv4": "0.0.0.0/0", "from_port": 443, "to_port": 443, "ip_protocol": "tcp"},
        ),
        rc(
            f"{app}aws_vpc_security_group_ingress_rule.alb_http_redirect",
            "aws_vpc_security_group_ingress_rule",
            {"cidr_ipv4": "0.0.0.0/0", "from_port": 80, "to_port": 80, "ip_protocol": "tcp"},
        ),
        rc(
            f"{app}aws_vpc_security_group_ingress_rule.app_from_alb",
            "aws_vpc_security_group_ingress_rule",
            {
                "referenced_security_group_id": "sg-0alb",
                "from_port": 8080,
                "to_port": 8080,
                "ip_protocol": "tcp",
            },
        ),
        rc(
            f"{app}aws_vpc_security_group_ingress_rule.db_from_app",
            "aws_vpc_security_group_ingress_rule",
            {
                "referenced_security_group_id": "sg-0app",
                "from_port": 5432,
                "to_port": 5432,
                "ip_protocol": "tcp",
            },
        ),
    ]
    rules += [
        rc(
            f"{kms}aws_kms_key.{k}",
            "aws_kms_key",
            {"enable_key_rotation": True, "policy": SCOPED_POLICY},
        )
        for k in ("logs", "s3", "rds", "ebs")
    ]
    rules += [
        rc(
            f"{sb}aws_s3_bucket_public_access_block.trail",
            "aws_s3_bucket_public_access_block",
            {
                "block_public_acls": True,
                "block_public_policy": True,
                "ignore_public_acls": True,
                "restrict_public_buckets": True,
            },
        ),
        rc(
            f"{app}aws_s3_bucket_public_access_block.alb_logs",
            "aws_s3_bucket_public_access_block",
            {
                "block_public_acls": True,
                "block_public_policy": True,
                "ignore_public_acls": True,
                "restrict_public_buckets": True,
            },
        ),
        rc(
            f"{sb}aws_s3_bucket_server_side_encryption_configuration.trail",
            "aws_s3_bucket_server_side_encryption_configuration",
            {
                "rule": [
                    {
                        "apply_server_side_encryption_by_default": [
                            {"sse_algorithm": "aws:kms", "kms_master_key_id": KMS_ARN}
                        ],
                        "bucket_key_enabled": True,
                    }
                ]
            },
        ),
        rc(
            f"{app}aws_s3_bucket_server_side_encryption_configuration.alb_logs",
            "aws_s3_bucket_server_side_encryption_configuration",
            {"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}]},
        ),
        rc(
            f"{sb}aws_s3_bucket_versioning.trail",
            "aws_s3_bucket_versioning",
            {"versioning_configuration": [{"status": "Enabled"}]},
        ),
        rc(
            f"{app}aws_s3_bucket_versioning.alb_logs",
            "aws_s3_bucket_versioning",
            {"versioning_configuration": [{"status": "Enabled"}]},
        ),
        rc(
            f"{sb}aws_s3_bucket_policy.trail",
            "aws_s3_bucket_policy",
            {"policy": SECURE_TRANSPORT_POLICY},
        ),
        rc(
            f"{app}aws_s3_bucket_policy.alb_logs",
            "aws_s3_bucket_policy",
            {"policy": SECURE_TRANSPORT_POLICY},
        ),
        rc(
            f"{sb}aws_s3_bucket_lifecycle_configuration.trail",
            "aws_s3_bucket_lifecycle_configuration",
            {
                "rule": [
                    {
                        "id": "archive-to-glacier",
                        "transition": [{"days": 90, "storage_class": "GLACIER"}],
                    }
                ]
            },
        ),
        rc(
            f"{sb}aws_s3_account_public_access_block.this",
            "aws_s3_account_public_access_block",
            {
                "block_public_acls": True,
                "block_public_policy": True,
                "ignore_public_acls": True,
                "restrict_public_buckets": True,
            },
        ),
    ]
    return rules

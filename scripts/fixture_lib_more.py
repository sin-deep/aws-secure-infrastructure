"""Second half of the sample plan: logging, encryption, IAM, app platform and database."""

from __future__ import annotations

import json
from typing import Any

from scripts.fixture_lib import (
    BOUNDARY_ARN,
    KMS_ARN,
    MFA_TRUST,
    SCOPED_POLICY,
    TLS13,
    rc,
)

CONFIG_RULES = [
    "s3-public-read-prohibited",
    "s3-public-write-prohibited",
    "ebs-encrypted-volumes",
    "rds-storage-encrypted",
    "rds-instance-public-access",
    "vpc-flow-logs-enabled",
    "iam-password-policy",
    "cloudtrail-enabled",
    "root-account-mfa-enabled",
    "restricted-ssh",
]


def logging_resources() -> list[dict[str, Any]]:
    sb = "module.security_baseline."
    items = [
        rc(
            f"{sb}aws_cloudtrail.this",
            "aws_cloudtrail",
            {
                "name": "aegis-dev-trail",
                "is_multi_region_trail": True,
                "enable_log_file_validation": True,
                "include_global_service_events": True,
                "kms_key_id": KMS_ARN,
            },
        ),
        rc(f"{sb}aws_guardduty_detector.this", "aws_guardduty_detector", {"enable": True}),
        rc(
            f"{sb}aws_config_configuration_recorder.this",
            "aws_config_configuration_recorder",
            {
                "name": "aegis-dev-recorder",
                "recording_group": [{"all_supported": True, "include_global_resource_types": True}],
            },
        ),
        rc(
            f"{sb}aws_config_delivery_channel.this",
            "aws_config_delivery_channel",
            {"name": "aegis-dev-channel", "s3_bucket_name": "aegis-dev-111122223333-trail-logs"},
        ),
    ]
    for key in CONFIG_RULES:
        items.append(
            rc(
                f'{sb}aws_config_config_rule.managed["{key}"]',
                "aws_config_config_rule",
                {
                    "name": f"aegis-dev-{key}",
                    "source": [{"owner": "AWS", "source_identifier": key.upper()}],
                },
            )
        )
    items.append(
        rc(
            "module.app_platform.aws_cloudwatch_log_group.app",
            "aws_cloudwatch_log_group",
            {"name": "/aegis/aegis-dev/app", "kms_key_id": KMS_ARN, "retention_in_days": 365},
        )
    )
    return items


def encryption_and_iam_resources() -> list[dict[str, Any]]:
    sb, iam = "module.security_baseline.", "module.iam."
    items = [
        rc(
            f"{sb}aws_ebs_encryption_by_default.this",
            "aws_ebs_encryption_by_default",
            {"enabled": True},
        ),
        rc(
            "module.app_platform.aws_secretsmanager_secret_rotation.master",
            "aws_secretsmanager_secret_rotation",
            {"rotation_rules": [{"automatically_after_days": 30}]},
        ),
        rc(
            f"{sb}aws_iam_account_password_policy.this",
            "aws_iam_account_password_policy",
            {
                "minimum_password_length": 14,
                "require_lowercase_characters": True,
                "require_uppercase_characters": True,
                "require_numbers": True,
                "require_symbols": True,
                "allow_users_to_change_password": True,
            },
        ),
        rc(
            f"{iam}aws_iam_role.break_glass",
            "aws_iam_role",
            {
                "name": "aegis-dev-break-glass",
                "max_session_duration": 3600,
                "assume_role_policy": MFA_TRUST,
                "permissions_boundary": BOUNDARY_ARN,
            },
        ),
        rc(
            f"{iam}aws_iam_role.auditor",
            "aws_iam_role",
            {
                "name": "aegis-dev-auditor",
                "max_session_duration": 3600,
                "permissions_boundary": BOUNDARY_ARN,
            },
        ),
        rc(
            f"{iam}aws_iam_role.app_task",
            "aws_iam_role",
            {"name": "aegis-dev-app-task", "permissions_boundary": BOUNDARY_ARN},
        ),
        rc(
            f"{iam}aws_iam_role_policy.app_task",
            "aws_iam_role_policy",
            {"name": "app-task-scoped", "policy": SCOPED_POLICY},
        ),
    ]
    return items


def app_and_db_resources(*, dev: bool = True) -> list[dict[str, Any]]:
    app = "module.app_platform."
    waf_rules = [
        {
            "name": f"rule-{i}",
            "priority": i * 10,
            "statement": [{"managed_rule_group_statement": [{"name": name, "vendor_name": "AWS"}]}],
        }
        for i, name in enumerate(
            [
                "AWSManagedRulesCommonRuleSet",
                "AWSManagedRulesKnownBadInputsRuleSet",
                "AWSManagedRulesSQLiRuleSet",
            ],
            start=1,
        )
    ]
    items = [
        rc(
            f"{app}aws_lb.this",
            "aws_lb",
            {
                "name": "aegis-dev-alb",
                "internal": False,
                "drop_invalid_header_fields": True,
                "access_logs": [
                    {"enabled": True, "bucket": "aegis-dev-111122223333-alb-logs", "prefix": "alb"}
                ],
            },
        ),
        rc(
            f"{app}aws_lb_listener.https",
            "aws_lb_listener",
            {
                "protocol": "HTTPS",
                "port": 443,
                "ssl_policy": TLS13,
                "default_action": [{"type": "forward"}],
            },
        ),
        rc(
            f"{app}aws_lb_listener.http_redirect",
            "aws_lb_listener",
            {"protocol": "HTTP", "port": 80, "default_action": [{"type": "redirect"}]},
        ),
        rc(
            f"{app}aws_wafv2_web_acl.this",
            "aws_wafv2_web_acl",
            {
                "name": "aegis-dev-web-acl",
                "rule": waf_rules,
                "visibility_config": [{"cloudwatch_metrics_enabled": True, "sampled_requests_enabled": True}],
            },
        ),
        rc(
            f"{app}aws_launch_template.app",
            "aws_launch_template",
            {
                "image_id": "ami-0123456789abcdef0",
                "instance_type": "t3.micro",
                "metadata_options": [{"http_tokens": "required", "http_put_response_hop_limit": 1}],
                "block_device_mappings": [{"device_name": "/dev/xvda", "ebs": [{"encrypted": "true"}]}],
            },
        ),
        rc(
            f"{app}aws_db_instance.this",
            "aws_db_instance",
            {
                "identifier": "aegis-dev-postgres",
                "engine": "postgres",
                "publicly_accessible": False,
                "storage_encrypted": True,
                "kms_key_id": KMS_ARN,
                "multi_az": False,
                "deletion_protection": not dev,
                "manage_master_user_password": True,
            },
        ),
    ]

    return items


def sample_resources() -> list[dict[str, Any]]:
    """The full baseline: network and storage (fixture_lib) plus everything here."""
    from scripts.fixture_lib import secure_resources

    return secure_resources() + logging_resources() + encryption_and_iam_resources() + app_and_db_resources()


def as_plan(resources: list[dict[str, Any]]) -> str:
    plan = {
        "format_version": "1.2",
        "terraform_version": "1.9.8",
        "planned_values": {"root_module": {"resources": []}},
        "resource_changes": resources,
    }
    return json.dumps(plan, indent=2) + "\n"

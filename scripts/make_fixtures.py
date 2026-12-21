"""Write the sample plans under tests/fixtures.

Usage: python scripts/make_fixtures.py

Produces:
  plan_secure.json    the baseline. Passes everything except three waived checks.
  plan_insecure.json  the baseline with a long list of regressions.
  plan_drift.json     the baseline plus two regressions and one improvement.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from scripts.fixture_lib import rc
from scripts.fixture_lib_more import as_plan, sample_resources

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


def find(resources: list[dict[str, Any]], suffix: str) -> dict[str, Any]:
    for item in resources:
        if item["address"].endswith(suffix):
            return item["change"]["after"]
    raise KeyError(suffix)


def drop_resource(resources: list[dict[str, Any]], suffix: str) -> None:
    resources[:] = [r for r in resources if not r["address"].endswith(suffix)]


def open_sg_rule(name: str, port: int) -> dict[str, Any]:
    return rc(
        f"module.app_platform.aws_vpc_security_group_ingress_rule.{name}",
        "aws_vpc_security_group_ingress_rule",
        {"cidr_ipv4": "0.0.0.0/0", "from_port": port, "to_port": port, "ip_protocol": "tcp"},
    )


def build_insecure() -> list[dict[str, Any]]:
    res = sample_resources()
    find(res, "aws_flow_log.this").update(traffic_type="REJECT")
    find(res, "aws_flow_log.this").pop("log_destination")
    find(res, "aws_default_security_group.locked").update(
        ingress=[{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}],
        egress=[{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}],
    )
    res.append(
        rc(
            "module.app_platform.aws_security_group.bastion",
            "aws_security_group",
            {
                "name": "bastion",
                "ingress": [
                    {
                        "from_port": 22,
                        "to_port": 22,
                        "protocol": "tcp",
                        "cidr_blocks": ["0.0.0.0/0"],
                        "ipv6_cidr_blocks": [],
                    }
                ],
            },
        )
    )
    res.append(open_sg_rule("bastion_ssh", 22))
    find(res, "aws_kms_key.rds").update(enable_key_rotation=False)
    find(res, "aws_cloudwatch_log_group.flow").pop("kms_key_id")
    find(res, "aws_cloudwatch_log_group.flow").pop("retention_in_days")
    find(res, "aws_network_acl.data")["ingress"].append(
        {
            "rule_no": 200,
            "protocol": "6",
            "from_port": 22,
            "to_port": 22,
            "cidr_block": "0.0.0.0/0",
            "action": "allow",
        }
    )
    find(res, "aws_s3_bucket_public_access_block.trail").update(
        block_public_acls=False, restrict_public_buckets=False
    )
    find(res, "aws_s3_bucket_server_side_encryption_configuration.trail")["rule"][0][
        "apply_server_side_encryption_by_default"
    ][0]["sse_algorithm"] = "AES256"
    find(res, "aws_s3_bucket_versioning.trail")["versioning_configuration"][0]["status"] = "Suspended"
    find(res, "aws_s3_bucket_policy.trail")["policy"] = "{}"
    find(res, "aws_s3_bucket_lifecycle_configuration.trail")["rule"][0]["transition"][0]["storage_class"] = (
        "STANDARD_IA"
    )
    find(res, "aws_s3_account_public_access_block.this")["restrict_public_buckets"] = False
    trail = find(res, "aws_cloudtrail.this")
    trail.update(is_multi_region_trail=False, enable_log_file_validation=False)
    trail.pop("kms_key_id")
    find(res, "aws_guardduty_detector.this")["enable"] = False
    find(res, "aws_config_configuration_recorder.this")["recording_group"][0]["all_supported"] = False
    find(res, 'managed["restricted-ssh"]')["source"][0]["owner"] = "CUSTOM"
    find(res, "aws_config_delivery_channel.this").pop("s3_bucket_name")
    find(res, "aws_ebs_encryption_by_default.this")["enabled"] = False
    find(res, "aws_iam_account_password_policy.this").update(minimum_password_length=8, require_symbols=False)
    res.append(
        rc(
            "module.iam.aws_iam_role.legacy_ci",
            "aws_iam_role",
            {"name": "legacy-ci", "permissions_boundary": None},
        )
    )
    find(res, "aws_iam_role.break_glass").update(
        max_session_duration=43200,
        assume_role_policy=json.dumps(
            {"Statement": [{"Action": "sts:AssumeRole", "Effect": "Allow"}]}, separators=(",", ":")
        ),
    )
    res.append(
        rc(
            "module.iam.aws_iam_role_policy.legacy_admin",
            "aws_iam_role_policy",
            {
                "name": "legacy-admin",
                "policy": json.dumps(
                    {"Statement": [{"Action": "*", "Effect": "Allow", "Resource": "*"}]},
                    separators=(",", ":"),
                ),
            },
        )
    )
    find(res, "aws_lb_listener.https")["ssl_policy"] = "ELBSecurityPolicy-2016-08"
    find(res, "aws_lb_listener.http_redirect")["default_action"][0]["type"] = "forward"
    find(res, "aws_lb.this").update(drop_invalid_header_fields=False)
    find(res, "aws_lb.this")["access_logs"][0]["enabled"] = False
    waf = find(res, "aws_wafv2_web_acl.this")
    waf["rule"] = waf["rule"][:2]
    waf["visibility_config"][0]["cloudwatch_metrics_enabled"] = False
    lt = find(res, "aws_launch_template.app")
    lt["metadata_options"][0].update(http_tokens="optional", http_put_response_hop_limit=3)
    lt["block_device_mappings"][0]["ebs"][0]["encrypted"] = "false"
    db = find(res, "aws_db_instance.this")
    db.update(publicly_accessible=True, storage_encrypted=False, manage_master_user_password=False)
    db.pop("kms_key_id")
    res.append(
        rc(
            "module.app_platform.aws_security_group.legacy_web",
            "aws_security_group",
            {
                "name": "legacy-web",
                "ingress": [
                    {
                        "from_port": 3389,
                        "to_port": 3389,
                        "protocol": "tcp",
                        "cidr_blocks": ["0.0.0.0/0"],
                    }
                ],
            },
        )
    )
    return res


def build_drift() -> list[dict[str, Any]]:
    res = sample_resources()
    res.append(open_sg_rule("bastion_ssh", 22))
    find(res, "aws_flow_log.this")["traffic_type"] = "ACCEPT"
    find(res, "aws_s3_bucket_versioning.trail")["versioning_configuration"][0]["status"] = "Suspended"
    find(res, "aws_db_instance.this")["deletion_protection"] = True
    return res


def main() -> int:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    outputs = {
        "plan_secure.json": sample_resources(),
        "plan_insecure.json": build_insecure(),
        "plan_drift.json": build_drift(),
    }
    for name, resources in outputs.items():
        (FIXTURES / name).write_text(as_plan(resources), encoding="utf-8")
        print(f"wrote {FIXTURES / name} ({len(resources)} resources)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

locals {
  name_prefix = "aegis-${var.environment}"

  tags = merge(var.tags, {
    Environment = var.environment
    Project     = "aegis-aws-baseline"
    ManagedBy   = "terraform"
  })
}

module "kms" {
  source = "../../modules/kms"

  name_prefix          = local.name_prefix
  account_id           = var.account_id
  region               = var.region
  admin_role_arns      = var.kms_admin_role_arns
  deletion_window_days = var.kms_deletion_window_days
  tags                 = local.tags
}

module "iam" {
  source = "../../modules/iam"

  name_prefix                = local.name_prefix
  region                     = var.region
  break_glass_principal_arns = var.break_glass_principal_arns
  auditor_principal_arns     = var.auditor_principal_arns
  app_secret_arn             = module.app_platform.db_master_secret_arn
  app_kms_key_arn            = module.kms.rds_key_arn
  app_log_group_arn          = aws_cloudwatch_log_group.app.arn
  tags                       = local.tags
}

module "network" {
  source = "../../modules/network"

  name                     = local.name_prefix
  vpc_cidr                 = var.vpc_cidr
  nat_strategy             = var.nat_strategy
  flow_log_kms_key_arn     = module.kms.logs_key_arn
  flow_log_retention_days  = var.flow_log_retention_days
  permissions_boundary_arn = module.iam.permissions_boundary_arn
  tags                     = local.tags
}

module "security_baseline" {
  source = "../../modules/security-baseline"

  name_prefix              = local.name_prefix
  account_id               = var.account_id
  region                   = var.region
  kms_s3_key_arn           = module.kms.s3_key_arn
  kms_ebs_key_arn          = module.kms.ebs_key_arn
  permissions_boundary_arn = module.iam.permissions_boundary_arn
  tags                     = local.tags
}

module "app_platform" {
  source = "../../modules/app-platform"

  name_prefix             = local.name_prefix
  account_id              = var.account_id
  vpc_id                  = module.network.vpc_id
  public_subnet_ids       = module.network.public_subnet_ids
  app_subnet_ids          = module.network.app_subnet_ids
  data_subnet_ids         = module.network.data_subnet_ids
  certificate_arn         = var.certificate_arn
  ami_id                  = var.ami_id
  instance_type           = var.instance_type
  instance_profile_name   = module.iam.app_instance_profile_name
  ebs_kms_key_arn         = module.kms.ebs_key_arn
  rds_kms_key_arn         = module.kms.rds_key_arn
  logs_kms_key_arn        = module.kms.logs_key_arn
  multi_az                = var.multi_az
  deletion_protection     = var.deletion_protection
  alb_deletion_protection = var.deletion_protection
  min_size                = var.min_size
  desired_capacity        = var.desired_capacity
  max_size                = var.max_size
  tags                    = local.tags
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/aegis/${local.name_prefix}/app"
  retention_in_days = 365
  kms_key_id        = module.kms.logs_key_arn

  tags = local.tags
}

# PCI DSS 4.0 CDE Network Segmentation & Descoping Architecture
# OPSEC Note: Uses RFC 5737 documentation IP blocks (192.0.2.0/24 & 198.51.100.0/24)

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-west-2"
}

# 1. Out-of-Scope Corporate / General SaaS VPC
resource "aws_vpc" "corporate_non_cde_vpc" {
  cidr_block           = "192.0.2.0/24"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name      = "non-cde-general-vpc"
    PCIScope  = "out-of-scope"
    ManagedBy = "Terraform"
  }
}

# 2. Isolated Cardholder Data Environment (CDE) VPC
resource "aws_vpc" "isolated_cde_vpc" {
  cidr_block           = "198.51.100.0/24"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name      = "isolated-cde-payment-vpc"
    PCIScope  = "in-scope-cde"
    ManagedBy = "Terraform"
  }
}

resource "aws_subnet" "cde_private_subnet" {
  vpc_id                  = aws_vpc.isolated_cde_vpc.id
  cidr_block              = "198.51.100.0/26"
  availability_zone       = "us-west-2a"
  map_public_ip_on_launch = false

  tags = {
    Name     = "cde-private-payment-subnet"
    PCIScope = "in-scope-cde"
  }
}

# 3. Strict CDE Security Group (PCI DSS 4.0 Req 1.2.1 & 1.3.1)
# Explicitly denies ingress from Corporate Non-CDE VPC (192.0.2.0/24) and 0.0.0.0/0
resource "aws_security_group" "cde_payment_service_sg" {
  name        = "cde-payment-processor-sg"
  description = "Strict boundary enforcement for isolated CDE tokenization microservice"
  vpc_id      = aws_vpc.isolated_cde_vpc.id

  tags = {
    Name       = "cde-payment-processor-sg"
    Compliance = "PCI-DSS-4.0-Req-1.3"
    PCIScope   = "in-scope-cde"
  }
}

resource "aws_vpc_security_group_ingress_rule" "cde_internal_api_ingress" {
  security_group_id = aws_security_group.cde_payment_service_sg.id
  description       = "Allow TLS 1.3 payment payload from internal CDE proxy only"
  cidr_ipv4         = "198.51.100.64/26"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "cde_processor_egress" {
  security_group_id = aws_security_group.cde_payment_service_sg.id
  description       = "Outbound tokenization traffic to validated payment processor only"
  cidr_ipv4         = "203.0.113.10/32"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"

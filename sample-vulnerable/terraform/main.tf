# Intentionally misconfigured Terraform for the IaC-scan demo.
# Do NOT apply. Each block maps to a Checkov check / CWE.

provider "aws" {
  region = "us-east-1"
}

# CKV_AWS_20 / CWE-732: S3 bucket granted public-read ACL.
resource "aws_s3_bucket" "data" {
  bucket = "gatekeeper-demo-crown-jewels"
  acl    = "public-read"
}

# CKV_AWS_19 / CWE-311: no server-side encryption on the bucket.
resource "aws_s3_bucket_object" "secret" {
  bucket  = aws_s3_bucket.data.id
  key     = "secrets.txt"
  content = "db_password=hunter2"
}

# CKV_AWS_24 / CWE-284: SSH (22) open to the entire internet.
resource "aws_security_group" "open" {
  name = "open-sg"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

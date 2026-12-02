// CLEAN counterpart of the Terraform fixture. Private, encrypted, access-blocked.
// Checkov should pass the checks the vulnerable fixture fails.

provider "aws" {
  region = "us-east-1"
}

resource "aws_s3_bucket" "private" {
  bucket = "group19-demo-private-bucket"
}

resource "aws_s3_bucket_public_access_block" "private" {
  bucket                  = aws_s3_bucket.private.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "private" {
  bucket = aws_s3_bucket.private.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_versioning" "private" {
  bucket = aws_s3_bucket.private.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_security_group" "restricted" {
  name        = "restricted"
  description = "Allows SSH only from the corporate range"

  ingress {
    description = "SSH from corporate CIDR"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = true
}

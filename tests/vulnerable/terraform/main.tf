// INTENTIONALLY VULNERABLE — test fixture for the Checkov (IaC) scanner.
// Maps to the extra demo test: "Terraform with a public S3 bucket -> Checkov
// identifies it". Several misconfigurations are included so Checkov has a
// range of checks to fail.

provider "aws" {
  region = "us-east-1"
}

// VULN: S3 bucket with a public-read ACL.
resource "aws_s3_bucket" "public" {
  bucket = "group19-demo-public-bucket"
  acl    = "public-read"
}

// VULN: no encryption, no public-access block, no versioning on the bucket above.

// VULN: security group open to the world on SSH (22) and all ports.
resource "aws_security_group" "wide_open" {
  name        = "wide-open"
  description = "Allows all inbound traffic"

  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

// VULN: unencrypted EBS volume.
resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = false
}

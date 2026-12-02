
resource "aws_cloudwatch_log_group" "app" {
  name              = "/ecs/${var.container_name}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.cloudwatch.arn
  tags = {
    Name = "${var.project_name}-logs"
  }
}

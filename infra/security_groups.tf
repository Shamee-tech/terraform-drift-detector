# --------------------------------------------------
# Security Group for Drift Detection Lab EC2
# --------------------------------------------------

resource "aws_security_group" "drift_detection_ec2" {
  name        = "drift-detection-ec2-sg"
  description = "Security group for drift detection lab EC2"
  vpc_id      = aws_vpc.drift_detection.id

  ingress {
    description = "SSH access from trusted IP"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.ssh_allowed_cidr]
  }

  egress {
    description = "Allow outbound traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name        = "drift-detection-ec2-sg"
    Project     = var.project_name
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

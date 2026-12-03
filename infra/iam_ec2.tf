
# --------------------------------------------------
# 1. IAM Role for EC2
# --------------------------------------------------

resource "aws_iam_role" "ec2_ssm" {
  name = "drift-detection-ec2-ssm-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "ec2.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = {
    Project     = var.project_name
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

# --------------------------------------------------
# 2. Attach Systems Manager permissions
# --------------------------------------------------

resource "aws_iam_role_policy_attachment" "ec2_ssm" {
  role       = aws_iam_role.ec2_ssm.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# --------------------------------------------------
# 3. Create Instance Profile
# --------------------------------------------------

resource "aws_iam_instance_profile" "ec2_ssm" {
  name = "drift-detection-ec2-instance-profile"
  role = aws_iam_role.ec2_ssm.name

  tags = {
    Project     = var.project_name
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

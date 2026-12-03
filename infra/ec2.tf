
# --------------------------------------------------
# 1. Retrieve the latest Amazon Linux 2023 AMI
# --------------------------------------------------

data "aws_ssm_parameter" "amazon_linux_2023_ami" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

# --------------------------------------------------
# 2. Create EC2 instance
# --------------------------------------------------

resource "aws_instance" "drift_detection" {
  ami           = data.aws_ssm_parameter.amazon_linux_2023_ami.value
  instance_type = var.ec2_instance_type
  subnet_id     = aws_subnet.public.id

  vpc_security_group_ids = [
    aws_security_group.drift_detection_ec2.id
  ]

  iam_instance_profile = aws_iam_instance_profile.ec2_ssm.name

  root_block_device {
    volume_size           = var.ec2_root_volume_size
    volume_type           = "gp3"
    encrypted             = true
    delete_on_termination = true
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  tags = {
    Name        = "drift-detection-ec2"
    Project     = var.project_name
    Environment = var.environment
    ManagedBy   = "Terraform"
    Role        = "DriftDetectionTarget"
  }
}

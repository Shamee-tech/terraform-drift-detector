output "vpc_id" {
  description = "ID of the drift detection VPC"
  value       = aws_vpc.drift_detection.id
}

output "vpc_cidr" {
  description = "CIDR range of our VPC"
  value       = aws_vpc.drift_detection.cidr_block
}

output "public_subnet_id" {
  description = "ID of the public subnet"
  value       = aws_subnet.public.id
}

output "public_subnet_cidr" {
  description = "CIDR range of our public subnet"
  value       = aws_subnet.public.cidr_block
}

output "internet_gateway_id" {
  description = "ID of our Internet Gateway"
  value       = aws_internet_gateway.drift_detection.id
}

output "public_route_table_id" {
  description = "ID of our public route table"
  value       = aws_route_table.public.id
}

output "security_group_id" {
  description = "ID of our EC2 security group"
  value       = aws_security_group.drift_detection_ec2.id
}

output "availability_zone" {
  description = "Availability Zone selected for the public subnet"
  value       = aws_subnet.public.availability_zone
}

# --------------------------------------------------
# EC2 Outputs
# --------------------------------------------------

output "ec2_instance_id" {
  description = "ID of the drift detection EC2 instance"
  value       = aws_instance.drift_detection.id
}

output "ec2_instance_type" {
  description = "Instance type of the drift detection EC2"
  value       = aws_instance.drift_detection.instance_type
}

output "ec2_ami_id" {
  description = "AMI ID used by the drift detection EC2"
  value       = aws_instance.drift_detection.ami
  sensitive   = true
}
output "ec2_public_ip" {
  description = "Public IP address of the drift detection EC2"
  value       = aws_instance.drift_detection.public_ip
}

output "ec2_public_dns" {
  description = "Public DNS name of the drift detection EC2"
  value       = aws_instance.drift_detection.public_dns
}

output "ec2_ssm_role_name" {
  description = "IAM role attached to the EC2 instance"
  value       = aws_iam_role.ec2_ssm.name
}

output "ec2_instance_profile_name" {
  description = "Instance profile attached to the EC2 instance"
  value       = aws_iam_instance_profile.ec2_ssm.name
}
